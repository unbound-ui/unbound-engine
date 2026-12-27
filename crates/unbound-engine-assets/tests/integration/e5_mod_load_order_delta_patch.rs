use unbound_engine_assets::{
    MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION, ModId, ModLoadOrderDeltaDiagnosticCode,
    ModLoadOrderDeltaError, ModLoadOrderDeltaOpKind, ModLoadOrderDeltaPatch,
    ModLoadOrderDeltaPreflightOptions, ModLoadOrderDeltaRollbackPlan, ModLoadOrderEntry,
    ModLoadOrderManifest, ModLoadOrderPinPolicy, ModOverrideConflictPolicy,
    apply_mod_load_order_delta, apply_mod_load_order_delta_cloned_with_options,
    apply_mod_load_order_delta_rollback, apply_mod_load_order_delta_with_options,
    diagnose_mod_load_order_delta, diagnose_mod_load_order_delta_with_options,
    plan_mod_load_order_delta, verify_mod_load_order_delta,
    verify_mod_load_order_delta_with_options,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

#[allow(clippy::too_many_arguments)]
fn make_entry(
    id: &str,
    priority_slot: u32,
    enabled: bool,
    pin_policy: ModLoadOrderPinPolicy,
    override_policy: ModOverrideConflictPolicy,
    before: &[&str],
    after: &[&str],
    notes: &str,
) -> ModLoadOrderEntry {
    ModLoadOrderEntry::new(
        mod_id(id),
        priority_slot,
        enabled,
        pin_policy,
        override_policy,
        before.iter().map(|s| mod_id(s)),
        after.iter().map(|s| mod_id(s)),
        notes,
    )
    .expect("valid mod load order entry")
}

fn build_base_manifest() -> ModLoadOrderManifest {
    ModLoadOrderManifest::builder()
        .with_profile_id("campaign-main-v1")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
        .add_entry(make_entry(
            "core.engine",
            10,
            true,
            ModLoadOrderPinPolicy::CoreBaseLocked,
            ModOverrideConflictPolicy::FirstWins,
            &["core.framework", "mod.combat"],
            &[],
            "Engine base layer",
        ))
        .add_entry(make_entry(
            "core.framework",
            20,
            true,
            ModLoadOrderPinPolicy::PinnedOrder,
            ModOverrideConflictPolicy::MergePreferHigher,
            &["mod.combat", "mod.ui_theme"],
            &["core.engine"],
            "Shared modding framework",
        ))
        .add_entry(make_entry(
            "mod.combat",
            30,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &["mod.balance_patch"],
            &["core.framework"],
            "Combat overhaul",
        ))
        .add_entry(make_entry(
            "mod.ui_theme",
            40,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::MergePreferHigher,
            &[],
            &["core.framework"],
            "Custom HUD theme",
        ))
        .add_entry(make_entry(
            "mod.balance_patch",
            50,
            false,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::StrictFail,
            &[],
            &["mod.combat"],
            "Optional balance pass",
        ))
        .build()
        .expect("build base manifest")
}

fn build_target_manifest() -> ModLoadOrderManifest {
    ModLoadOrderManifest::builder()
        .with_profile_id("campaign-main-v2")
        .with_default_override_policy(ModOverrideConflictPolicy::MergePreferHigher)
        .add_entry(make_entry(
            "core.engine",
            10,
            true,
            ModLoadOrderPinPolicy::CoreBaseLocked,
            ModOverrideConflictPolicy::FirstWins,
            &["core.framework", "mod.combat"],
            &[],
            "Engine base layer",
        ))
        .add_entry(make_entry(
            "core.framework",
            25,
            true,
            ModLoadOrderPinPolicy::PinnedOrder,
            ModOverrideConflictPolicy::MergePreferHigher,
            &["mod.combat", "mod.ui_theme"],
            &["core.engine"],
            "Shifted framework slot after review",
        ))
        .add_entry(make_entry(
            "mod.combat",
            35,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::MergePreferHigher,
            &["mod.audio_fx"],
            &["core.framework"],
            "Combat overhaul v2",
        ))
        .add_entry(make_entry(
            "mod.ui_theme",
            40,
            false,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::MergePreferHigher,
            &[],
            &["core.framework"],
            "Temporarily disabled HUD theme",
        ))
        .add_entry(make_entry(
            "mod.audio_fx",
            60,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &[],
            &["mod.combat"],
            "Added combat audio pack",
        ))
        .build()
        .expect("build target manifest")
}

#[test]
fn e5_end_to_end_plan_preflight_apply_and_rollback_lifecycle() {
    let base = build_base_manifest();
    let target = build_target_manifest();

    assert_eq!(
        base.resolved_enabled_load_order(),
        vec![
            mod_id("core.engine"),
            mod_id("core.framework"),
            mod_id("mod.combat"),
            mod_id("mod.ui_theme"),
        ]
    );
    assert_eq!(
        target.resolved_enabled_load_order(),
        vec![
            mod_id("core.engine"),
            mod_id("core.framework"),
            mod_id("mod.combat"),
            mod_id("mod.audio_fx"),
        ]
    );

    // 1. 规划无变更空补丁
    let noop = plan_mod_load_order_delta(&base, &base, 1).expect("noop plan");
    assert!(noop.is_no_op());
    assert!(noop.verify_self_digest());
    let noop_ver = verify_mod_load_order_delta(&base, &noop).expect("noop verify");
    assert!(noop_ver.verify_self_digest());
    assert_eq!(noop_ver.mod_ops_verified, 0);

    // 2. 规划完整增量补丁
    let patch = plan_mod_load_order_delta(&base, &target, 2).expect("plan patch");
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.logical_patch_version, 2);
    assert_eq!(patch.stats.mods_added, 1);
    assert_eq!(patch.stats.mods_modified, 3);
    assert_eq!(patch.stats.mods_removed, 1);
    assert_eq!(patch.stats.mods_unchanged, 1);
    assert_eq!(patch.stats.slots_reordered, 2);
    assert_eq!(patch.stats.enabled_toggled, 1);
    assert_eq!(patch.stats.protected_mods_reordered, 1);
    assert_eq!(patch.stats.protected_mods_disabled_or_removed, 0);
    assert!(patch.stats.profile_id_changed);
    assert!(patch.stats.default_override_policy_changed);
    assert_eq!(patch.stats.base_enabled_mods, 4);
    assert_eq!(patch.stats.target_enabled_mods, 4);
    assert_eq!(patch.stats.net_enabled_delta, 0);

    // 3. 默认严格门禁拦截未审批的置顶锁定 Mod 重排（零副作用）
    let diag_unapproved = diagnose_mod_load_order_delta(&base, &patch);
    assert!(diag_unapproved.has_errors());
    assert!(diag_unapproved.verify_self_digest());
    assert!(diag_unapproved.diagnostics.iter().any(|d| {
        d.code == ModLoadOrderDeltaDiagnosticCode::ProtectedModMutationUnapproved
            && d.subject == "core.framework"
    }));
    let mut working = base.clone();
    assert!(matches!(
        apply_mod_load_order_delta(&mut working, &patch),
        Err(ModLoadOrderDeltaError::ProtectedModMutationUnapproved {
            mod_id: id,
            pin_policy: ModLoadOrderPinPolicy::PinnedOrder,
            op: ModLoadOrderDeltaOpKind::Modify,
            ..
        }) if id == "core.framework"
    ));
    assert_eq!(working, base);

    // 4. 传入受保护 Mod 审批白名单后：诊断清零、预检通过、原子应用并产出可执行单步回滚计划
    let approved_opts =
        ModLoadOrderDeltaPreflightOptions::with_approved_protected_mods([mod_id("core.framework")]);
    let diag_ok = diagnose_mod_load_order_delta_with_options(&base, &patch, &approved_opts);
    assert!(!diag_ok.has_errors());
    assert!(diag_ok.diagnostics.is_empty());
    assert!(diag_ok.verify_self_digest());

    let preflight =
        verify_mod_load_order_delta_with_options(&base, &patch, &approved_opts).expect("verify");
    assert!(preflight.verify_self_digest());
    assert_eq!(preflight.approved_protected_mutations, 1);
    assert_eq!(
        preflight.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    let (cloned_target, cloned_outcome) =
        apply_mod_load_order_delta_cloned_with_options(&base, &patch, &approved_opts)
            .expect("apply cloned");
    assert_eq!(cloned_target, target);
    assert_eq!(cloned_outcome.verification, preflight);

    let outcome = apply_mod_load_order_delta_with_options(&mut working, &patch, &approved_opts)
        .expect("apply in place");
    assert_eq!(working, target);
    assert_eq!(outcome, cloned_outcome);
    assert!(outcome.rollback.verify_self_digest());
    assert!(outcome.rollback.validate_integrity().is_ok());

    // 5. 单步逆向回滚：精确恢复至应用前基线
    let rb_report =
        apply_mod_load_order_delta_rollback(&mut working, &outcome.rollback).expect("rollback");
    assert_eq!(working, base);
    assert!(rb_report.verify_self_digest());
    assert_eq!(
        rb_report.simulated_target_digest_blake3,
        base.manifest_digest_blake3
    );
}

#[test]
fn e5_cross_input_order_determinism_is_byte_identical() {
    let base_a = build_base_manifest();
    let target_a = build_target_manifest();

    // 以完全乱序重建等价基线清单（含乱序 before/after 约束）
    let base_b = ModLoadOrderManifest::builder()
        .with_profile_id("campaign-main-v1")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
        .add_entry(make_entry(
            "mod.balance_patch",
            50,
            false,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::StrictFail,
            &[],
            &["mod.combat"],
            "Optional balance pass",
        ))
        .add_entry(make_entry(
            "mod.ui_theme",
            40,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::MergePreferHigher,
            &[],
            &["core.framework"],
            "Custom HUD theme",
        ))
        .add_entry(make_entry(
            "mod.combat",
            30,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &["mod.balance_patch"],
            &["core.framework"],
            "Combat overhaul",
        ))
        .add_entry(make_entry(
            "core.framework",
            20,
            true,
            ModLoadOrderPinPolicy::PinnedOrder,
            ModOverrideConflictPolicy::MergePreferHigher,
            &["mod.ui_theme", "mod.combat"],
            &["core.engine"],
            "Shared modding framework",
        ))
        .add_entry(make_entry(
            "core.engine",
            10,
            true,
            ModLoadOrderPinPolicy::CoreBaseLocked,
            ModOverrideConflictPolicy::FirstWins,
            &["mod.combat", "core.framework"],
            &[],
            "Engine base layer",
        ))
        .build()
        .expect("build base_b");

    assert_eq!(base_a, base_b);
    assert_eq!(base_a.manifest_digest_blake3, base_b.manifest_digest_blake3);
    assert_eq!(
        base_a.to_canonical_ron().expect("ron a"),
        base_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        base_a.to_deterministic_json(true),
        base_b.to_deterministic_json(true)
    );

    let patch_a = plan_mod_load_order_delta(&base_a, &target_a, 7).expect("patch a");
    let patch_b = plan_mod_load_order_delta(&base_b, &target_a, 7).expect("patch b");
    assert_eq!(patch_a, patch_b);
    assert_eq!(patch_a.patch_digest_blake3, patch_b.patch_digest_blake3);
    assert_eq!(
        patch_a.to_canonical_ron().expect("patch ron a"),
        patch_b.to_canonical_ron().expect("patch ron b")
    );
    assert_eq!(
        patch_a.to_deterministic_json(true),
        patch_b.to_deterministic_json(true)
    );
    assert_eq!(
        patch_a.to_deterministic_json(false),
        patch_b.to_deterministic_json(false)
    );
}

#[test]
fn e5_strict_lf_ron_json_roundtrip_crlf_and_buffer_reuse() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_mod_load_order_delta(&base, &target, 3).expect("patch");
    let opts =
        ModLoadOrderDeltaPreflightOptions::with_approved_protected_mods([mod_id("core.framework")]);
    let (_, outcome) =
        apply_mod_load_order_delta_cloned_with_options(&base, &patch, &opts).expect("apply");
    let diag = diagnose_mod_load_order_delta(&base, &patch);

    // 规范 LF 检查 + CRLF 往返一致性：Manifest
    let manifest_ron = base.to_canonical_ron().expect("manifest ron");
    assert!(manifest_ron.ends_with('\n') && !manifest_ron.contains('\r'));
    let parsed_manifest_ron =
        ModLoadOrderManifest::from_ron_str(&manifest_ron.replace('\n', "\r\n"))
            .expect("parse manifest ron crlf");
    assert_eq!(parsed_manifest_ron, base);
    assert_eq!(
        parsed_manifest_ron.to_canonical_ron().expect("re-ron"),
        manifest_ron
    );

    let manifest_json = base.to_deterministic_json(true);
    assert!(manifest_json.ends_with('\n') && !manifest_json.contains('\r'));
    let parsed_manifest_json =
        ModLoadOrderManifest::from_json_str(&manifest_json.replace('\n', "\r\n"))
            .expect("parse manifest json crlf");
    assert_eq!(parsed_manifest_json, base);
    assert_eq!(
        parsed_manifest_json.to_deterministic_json(true),
        manifest_json
    );

    // Patch RON & JSON CRLF 往返
    let patch_ron = patch.to_canonical_ron().expect("patch ron");
    assert!(patch_ron.ends_with('\n') && !patch_ron.contains('\r'));
    let parsed_patch_ron =
        ModLoadOrderDeltaPatch::from_ron_str(&patch_ron.replace('\n', "\r\n")).expect("patch ron");
    assert_eq!(parsed_patch_ron, patch);

    let patch_json = patch.to_deterministic_json(true);
    assert!(patch_json.ends_with('\n') && !patch_json.contains('\r'));
    let parsed_patch_json =
        ModLoadOrderDeltaPatch::from_json_str(&patch_json.replace('\n', "\r\n"))
            .expect("patch json");
    assert_eq!(parsed_patch_json, patch);

    // RollbackPlan RON & JSON CRLF 往返
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    assert!(rb_ron.ends_with('\n') && !rb_ron.contains('\r'));
    let parsed_rb_ron =
        ModLoadOrderDeltaRollbackPlan::from_ron_str(&rb_ron.replace('\n', "\r\n")).expect("rb ron");
    assert_eq!(parsed_rb_ron, outcome.rollback);

    let rb_json = outcome.rollback.to_deterministic_json(false);
    assert!(rb_json.ends_with('\n') && !rb_json.contains('\r'));
    let parsed_rb_json =
        ModLoadOrderDeltaRollbackPlan::from_json_str(&rb_json.replace('\n', "\r\n"))
            .expect("rb json");
    assert_eq!(parsed_rb_json, outcome.rollback);

    // *_into(&mut String) 脏缓冲复用逐字节一致
    let mut reuse_buf = String::from("DIRTY_PREFIX_SHOULD_BE_CLEARED");
    base.to_canonical_ron_into(&mut reuse_buf)
        .expect("manifest ron into");
    assert_eq!(reuse_buf, manifest_ron);
    base.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, manifest_json);

    patch
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("patch ron into");
    assert_eq!(reuse_buf, patch_ron);
    patch.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, patch_json);

    outcome
        .verification
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("ver ron into");
    assert_eq!(
        reuse_buf,
        outcome.verification.to_canonical_ron().expect("ver ron")
    );
    outcome
        .verification
        .to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, outcome.verification.to_deterministic_json(true));

    outcome
        .rollback
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("rb ron into");
    assert_eq!(reuse_buf, rb_ron);
    outcome
        .rollback
        .to_deterministic_json_into(&mut reuse_buf, false);
    assert_eq!(reuse_buf, rb_json);

    diag.to_canonical_ron_into(&mut reuse_buf)
        .expect("diag ron into");
    assert_eq!(reuse_buf, diag.to_canonical_ron().expect("diag ron"));
    diag.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, diag.to_deterministic_json(true));

    // 严格拒绝未知字段（RON 与 JSON）与 JSON 重复键
    let ron_unknown = patch_ron.replacen("schema_version:", "rogue_field: 1, schema_version:", 1);
    assert!(matches!(
        ModLoadOrderDeltaPatch::from_ron_str(&ron_unknown),
        Err(ModLoadOrderDeltaError::Deserialize { format: "RON", .. })
    ));
    let json_unknown = patch_json.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 1, \"schema_version\":",
        1,
    );
    assert!(matches!(
        ModLoadOrderDeltaPatch::from_json_str(&json_unknown),
        Err(ModLoadOrderDeltaError::Deserialize { format: "JSON", .. })
    ));
    let json_dup_key = patch_json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        ModLoadOrderDeltaPatch::from_json_str(&json_dup_key),
        Err(ModLoadOrderDeltaError::Deserialize { format: "JSON", .. })
    ));
}

#[test]
fn e5_fault_injection_rejects_with_zero_side_effects() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_mod_load_order_delta(&base, &target, 4).expect("patch");
    let opts =
        ModLoadOrderDeltaPreflightOptions::with_approved_protected_mods([mod_id("core.framework")]);

    // 1. 逻辑版本号为 0 被拒绝
    assert!(matches!(
        plan_mod_load_order_delta(&base, &target, 0),
        Err(ModLoadOrderDeltaError::InvalidPatchVersion { version: 0 })
    ));

    // 2. 自摘要篡改被拒绝，且原清单零副作用
    let mut tampered_patch = patch.clone();
    tampered_patch.patch_digest_blake3[0] ^= 0xff;
    let mut working = base.clone();
    assert!(matches!(
        apply_mod_load_order_delta_with_options(&mut working, &tampered_patch, &opts),
        Err(ModLoadOrderDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let tamper_diag = diagnose_mod_load_order_delta_with_options(&base, &tampered_patch, &opts);
    assert!(tamper_diag.has_errors());
    assert!(
        tamper_diag
            .diagnostics
            .iter()
            .any(|d| d.code == ModLoadOrderDeltaDiagnosticCode::SelfDigestMismatch)
    );

    // 3. 基线漂移（当前清单已变化）被拒绝，零副作用
    let drifted_base = ModLoadOrderManifest::builder()
        .with_profile_id("campaign-main-v1")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
        .add_entries(base.entries.values().cloned())
        .add_entry(make_entry(
            "mod.extra",
            99,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &[],
            &[],
            "drifted",
        ))
        .build()
        .expect("drifted base");
    let mut working_drifted = drifted_base.clone();
    assert!(matches!(
        apply_mod_load_order_delta_with_options(&mut working_drifted, &patch, &opts),
        Err(ModLoadOrderDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(working_drifted, drifted_base);

    // 4. 核心基座（CoreBaseLocked）无审批禁用或移除均零副作用拒绝
    let target_disable_core = ModLoadOrderManifest::builder()
        .with_profile_id("campaign-main-v1")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
        .add_entries(base.entries.values().cloned().map(|mut e| {
            if e.mod_id.as_str() == "core.engine" {
                e.enabled = false;
            }
            e
        }))
        .build()
        .expect("target disable core");
    let disable_core_patch =
        plan_mod_load_order_delta(&base, &target_disable_core, 5).expect("disable core patch");
    assert_eq!(
        disable_core_patch.stats.protected_mods_disabled_or_removed,
        1
    );
    let mut working_core = base.clone();
    assert!(matches!(
        apply_mod_load_order_delta(&mut working_core, &disable_core_patch),
        Err(ModLoadOrderDeltaError::ProtectedModMutationUnapproved {
            mod_id: id,
            pin_policy: ModLoadOrderPinPolicy::CoreBaseLocked,
            op: ModLoadOrderDeltaOpKind::Modify,
            ..
        }) if id == "core.engine"
    ));
    assert_eq!(working_core, base);

    let target_remove_core = ModLoadOrderManifest::builder()
        .with_profile_id("campaign-main-v1")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
        .add_entries(
            base.entries
                .values()
                .filter(|e| e.mod_id.as_str() != "core.engine")
                .cloned(),
        )
        .build()
        .expect("target remove core");
    let remove_core_patch =
        plan_mod_load_order_delta(&base, &target_remove_core, 6).expect("remove core patch");
    let mut working_remove = base.clone();
    assert!(matches!(
        apply_mod_load_order_delta(&mut working_remove, &remove_core_patch),
        Err(ModLoadOrderDeltaError::ProtectedModMutationUnapproved {
            mod_id: id,
            pin_policy: ModLoadOrderPinPolicy::CoreBaseLocked,
            op: ModLoadOrderDeltaOpKind::Remove,
            ..
        }) if id == "core.engine"
    ));
    assert_eq!(working_remove, base);

    // 5. 重复 mod_id 与非法 mod_id 拦截
    let dup_builder = ModLoadOrderManifest::builder()
        .with_profile_id("dup-mod")
        .add_entry(make_entry(
            "mod.alpha",
            10,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &[],
            &[],
            "a",
        ))
        .add_entry(make_entry(
            "mod.alpha",
            20,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &[],
            &[],
            "b",
        ))
        .build();
    assert!(matches!(
        dup_builder,
        Err(ModLoadOrderDeltaError::DuplicateModId { mod_id }) if mod_id == "mod.alpha"
    ));

    let bad_mod_id_json = base
        .to_deterministic_json(true)
        .replace("\"mod.combat\"", "\"INVALID_MOD_ID!\"");
    assert!(matches!(
        ModLoadOrderManifest::from_json_str(&bad_mod_id_json),
        Err(ModLoadOrderDeltaError::Deserialize { format: "JSON", .. })
    ));

    let bad_mod_id_ron = base
        .to_canonical_ron()
        .expect("ron")
        .replace("\"mod.combat\"", "\"INVALID_MOD_ID!\"");
    assert!(matches!(
        ModLoadOrderManifest::from_ron_str(&bad_mod_id_ron),
        Err(ModLoadOrderDeltaError::InvalidModId { .. }
            | ModLoadOrderDeltaError::Deserialize { format: "RON", .. })
    ));

    // 6. 3-节点依赖环（A -> B -> C -> A）与拓扑违约拦截
    let three_cycle = ModLoadOrderManifest::builder()
        .with_profile_id("cycle-3")
        .add_entry(make_entry(
            "mod.a",
            10,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &["mod.b"],
            &[],
            "a",
        ))
        .add_entry(make_entry(
            "mod.b",
            20,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &["mod.c"],
            &[],
            "b",
        ))
        .add_entry(make_entry(
            "mod.c",
            30,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &["mod.a"],
            &[],
            "c",
        ))
        .build();
    assert!(matches!(
        three_cycle,
        Err(ModLoadOrderDeltaError::DependencyCycle { cycle_mods }) if cycle_mods.len() == 3
    ));

    let topo_violation = ModLoadOrderManifest::builder()
        .with_profile_id("topo-fail")
        .add_entry(make_entry(
            "mod.first",
            40,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &["mod.second"],
            &[],
            "declared before second but has higher slot",
        ))
        .add_entry(make_entry(
            "mod.second",
            20,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            &[],
            &[],
            "second",
        ))
        .build();
    assert!(matches!(
        topo_violation,
        Err(ModLoadOrderDeltaError::TopologicalOrderViolation {
            earlier_mod,
            later_mod,
            earlier_slot: 40,
            later_slot: 20,
        }) if earlier_mod == "mod.first" && later_mod == "mod.second"
    ));

    // 7. 补丁内重复条目与非规范顺序被拒绝
    let mut dup_patch = patch.clone();
    if let Some(first) = dup_patch.mod_deltas.first().cloned() {
        dup_patch.mod_deltas.insert(0, first);
    }
    assert!(matches!(
        dup_patch.validate_integrity(),
        Err(ModLoadOrderDeltaError::DuplicateModId { .. })
    ));

    let mut unordered_patch = patch.clone();
    unordered_patch.mod_deltas.reverse();
    assert!(matches!(
        unordered_patch.validate_integrity(),
        Err(ModLoadOrderDeltaError::NonCanonicalOrder { .. })
    ));

    // 8. 篡改回滚计划摘要与回滚时当前清单漂移均零副作用拒绝
    let mut applied = base.clone();
    let outcome =
        apply_mod_load_order_delta_with_options(&mut applied, &patch, &opts).expect("apply");
    let mut tampered_rb = outcome.rollback.clone();
    tampered_rb.rollback_digest_blake3[0] ^= 0xaa;
    assert!(matches!(
        apply_mod_load_order_delta_rollback(&mut applied, &tampered_rb),
        Err(ModLoadOrderDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(applied, target);

    let mut wrong_current = base.clone();
    assert!(matches!(
        apply_mod_load_order_delta_rollback(&mut wrong_current, &outcome.rollback),
        Err(ModLoadOrderDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(wrong_current, base);

    // 9. 不支持的 schema 版本被拒绝
    let mut bad_schema = patch;
    bad_schema.schema_version = MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION + 99;
    assert!(matches!(
        bad_schema.validate_integrity(),
        Err(ModLoadOrderDeltaError::UnsupportedSchemaVersion { .. })
    ));
}
