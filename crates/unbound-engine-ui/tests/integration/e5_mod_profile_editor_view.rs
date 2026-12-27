use unbound_engine_ui::{
    LockfileDiffKind, LockfileHealth, MOD_PROFILE_EDITOR_PROFILE_DIGEST_DOMAIN,
    MOD_PROFILE_EDITOR_STATE_DIGEST_DOMAIN, MOD_PROFILE_EDITOR_VIEW_DIGEST_DOMAIN,
    MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION, ModLockfileEntryInput, ModProfileDiffSeverity,
    ModProfileEditorAction, ModProfileEditorCodecError, ModProfileEditorError,
    ModProfileEditorFilter, ModProfileEditorIntent, ModProfileEditorViewModel,
    ModProfileEntryBadgeKind, ModProfileInput, ModProfileModInput,
    format_mod_profile_editor_view_json, format_mod_profile_editor_view_json_into,
    format_mod_profile_editor_view_ron, format_mod_profile_editor_view_ron_into,
    parse_mod_profile_editor_view_json_strict, parse_mod_profile_editor_view_ron_strict,
};

fn build_profile_fixture() -> Vec<ModProfileInput> {
    vec![
        ModProfileInput::new("profile_standard", "Standard Campaign")
            .with_active(true)
            .with_revision(4)
            .with_mod(
                ModProfileModInput::new("core.framework", "Core Framework", "1.0.0", "1111aaaa")
                    .with_load_order(10)
                    .with_tag("core"),
            )
            .with_mod(
                ModProfileModInput::new("ui.hud_plus", "HUD Plus", "2.1.0", "2222bbbb")
                    .with_load_order(20)
                    .with_dependency("core.framework")
                    .with_tag("ui"),
            )
            .with_mod(
                ModProfileModInput::new("audio.ambient", "Ambient Pack", "0.9.0", "3333cccc")
                    .with_load_order(30)
                    .with_enabled(false)
                    .with_tag("audio"),
            )
            .with_lockfile_entries(vec![
                ModLockfileEntryInput::new("core.framework", "1.0.0", "1111aaaa", 0),
                ModLockfileEntryInput::new("ui.hud_plus", "2.1.0", "2222bbbb", 1),
            ]),
        ModProfileInput::new("profile_tampered", "Experimental Overhaul")
            .with_revision(9)
            .with_mod(
                ModProfileModInput::new("gameplay.ai", "Tactical AI", "1.5.0", "4444dddd")
                    .with_load_order(10)
                    .with_dependency("core.framework")
                    .with_incompatibility("gameplay.legacy")
                    .with_tag("ai"),
            )
            .with_mod(
                ModProfileModInput::new("core.framework", "Core Framework", "1.2.0", "9999ffff")
                    .with_load_order(20)
                    .with_tag("core"),
            )
            .with_mod(
                ModProfileModInput::new("gameplay.legacy", "Legacy Balance", "0.4.0", "5555eeee")
                    .with_load_order(30)
                    .with_dependency("missing.dep")
                    .with_tag("balance"),
            )
            .with_lockfile_entries(vec![
                ModLockfileEntryInput::new("core.framework", "1.0.0", "1111aaaa", 0),
                ModLockfileEntryInput::new("gameplay.ai", "1.5.0", "4444dddd", 1),
                ModLockfileEntryInput::new("removed.shader", "3.0.0", "7777aaaa", 2),
            ]),
        ModProfileInput::new("profile_unlocked", "Sandbox Draft")
            .with_revision(1)
            .with_mod(
                ModProfileModInput::new("sandbox.tools", "Sandbox Tools", "0.1.0", "8888bbbb")
                    .with_load_order(10)
                    .with_tag("sandbox"),
            ),
    ]
}

#[test]
fn profile_switching_activation_and_summary_health_projection_work() {
    assert_eq!(MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION, 1);
    assert_eq!(
        MOD_PROFILE_EDITOR_STATE_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-profile-editor-state.v1"
    );
    assert_eq!(
        MOD_PROFILE_EDITOR_VIEW_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-profile-editor-view.v1"
    );
    assert_eq!(
        MOD_PROFILE_EDITOR_PROFILE_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-profile-editor-profile.v1"
    );

    let mut vm = ModProfileEditorViewModel::from_profiles(&build_profile_fixture())
        .expect("build profile editor view model");
    assert_eq!(vm.profile_count(), 3);
    assert!(!vm.is_empty());

    let initial = vm.project_view();
    assert_eq!(
        initial.active_profile_id.as_deref(),
        Some("profile_standard")
    );
    assert_eq!(
        initial.selected_profile_id.as_deref(),
        Some("profile_standard")
    );
    assert_eq!(initial.selected_lockfile_health, LockfileHealth::Clean);
    assert_eq!(initial.total_lockfile_diff_count, 0);
    assert_eq!(initial.profiles.len(), 3);

    // 校验三个配置档摘要按 profile_id 字典序排列且健康度精确
    assert_eq!(initial.profiles[0].profile_id, "profile_standard");
    assert!(initial.profiles[0].is_active);
    assert!(initial.profiles[0].is_selected);
    assert_eq!(initial.profiles[0].enabled_mod_count, 2);
    assert_eq!(initial.profiles[0].disabled_mod_count, 1);
    assert_eq!(initial.profiles[0].lockfile_health, LockfileHealth::Clean);

    assert_eq!(initial.profiles[1].profile_id, "profile_tampered");
    assert!(!initial.profiles[1].is_active);
    assert_eq!(
        initial.profiles[1].lockfile_health,
        LockfileHealth::IntegrityError
    );
    assert!(initial.profiles[1].error_diff_count >= 2);
    assert!(initial.profiles[1].warning_diff_count >= 3);

    assert_eq!(initial.profiles[2].profile_id, "profile_unlocked");
    assert_eq!(
        initial.profiles[2].lockfile_health,
        LockfileHealth::MissingLockfile
    );

    // 不可变纯值切换配置档（不修改原实例）
    let (immutable_next, select_outcome) = vm
        .with_action(ModProfileEditorAction::SelectProfile {
            profile_id: "profile_tampered".to_owned(),
        })
        .expect("pure select profile");
    assert_eq!(vm.selected_profile_id(), Some("profile_standard"));
    assert_eq!(
        immutable_next.selected_profile_id(),
        Some("profile_tampered")
    );
    assert_eq!(
        select_outcome.intent,
        ModProfileEditorIntent::ProfileSelected {
            previous_profile_id: Some("profile_standard".to_owned()),
            selected_profile_id: "profile_tampered".to_owned(),
        }
    );

    // 激活配置档会输出受控 ActivateProfile 意图并入队
    let activate = vm
        .dispatch(ModProfileEditorAction::ActivateProfile {
            profile_id: "profile_unlocked".to_owned(),
        })
        .expect("activate unlocked profile");
    assert_eq!(
        activate.view.active_profile_id.as_deref(),
        Some("profile_unlocked")
    );
    assert_eq!(
        activate.view.selected_profile_id.as_deref(),
        Some("profile_unlocked")
    );
    assert!(matches!(
        activate.intent,
        ModProfileEditorIntent::ActivateProfile {
            previous_active_profile_id: Some(ref prev),
            ref profile_id,
            ..
        } if prev == "profile_standard" && profile_id == "profile_unlocked"
    ));
    assert_eq!(vm.pending_intents().len(), 1);

    // 切换不存在的配置档报错
    assert!(matches!(
        vm.dispatch(ModProfileEditorAction::SelectProfile {
            profile_id: "profile_missing".to_owned(),
        }),
        Err(ModProfileEditorError::ProfileNotFound { profile_id }) if profile_id == "profile_missing"
    ));
}

#[test]
fn load_order_reordering_bounds_interception_and_controlled_intents_work() {
    let mut vm = ModProfileEditorViewModel::from_profiles(&build_profile_fixture())
        .expect("build profile editor view model");

    // 越界与非法索引拦截：首项上移、末项下移、目标索引越界、源索引越界
    assert!(matches!(
        vm.dispatch(ModProfileEditorAction::MoveModUp {
            mod_id: "core.framework".to_owned(),
        }),
        Err(ModProfileEditorError::IndexOutOfBounds {
            diagnostic_code: "E_UI_PROFILE_MOVE_UP_UNDERFLOW",
            ..
        })
    ));
    assert!(matches!(
        vm.dispatch(ModProfileEditorAction::MoveModDown {
            mod_id: "audio.ambient".to_owned(),
        }),
        Err(ModProfileEditorError::IndexOutOfBounds {
            diagnostic_code: "E_UI_PROFILE_MOVE_DOWN_OVERFLOW",
            ..
        })
    ));
    assert!(matches!(
        vm.dispatch(ModProfileEditorAction::ReorderMod {
            mod_id: "ui.hud_plus".to_owned(),
            target_index: 3,
        }),
        Err(ModProfileEditorError::IndexOutOfBounds {
            index: 3,
            len: 3,
            diagnostic_code: "E_UI_PROFILE_REORDER_OUT_OF_BOUNDS",
        })
    ));
    assert!(matches!(
        vm.dispatch(ModProfileEditorAction::ReorderModByIndex {
            from_index: 4,
            to_index: 0,
        }),
        Err(ModProfileEditorError::IndexOutOfBounds {
            index: 4,
            len: 3,
            diagnostic_code: "E_UI_PROFILE_REORDER_FROM_OUT_OF_BOUNDS",
        })
    ));
    assert!(matches!(
        vm.dispatch(ModProfileEditorAction::ReorderModByIndex {
            from_index: 0,
            to_index: 5,
        }),
        Err(ModProfileEditorError::IndexOutOfBounds {
            index: 5,
            len: 3,
            diagnostic_code: "E_UI_PROFILE_REORDER_TO_OUT_OF_BOUNDS",
        })
    ));

    // 合法重排：将 ui.hud_plus 上移至索引 0，触发顺序漂移与依赖顺序倒置徽章
    let moved = vm
        .dispatch(ModProfileEditorAction::MoveModUp {
            mod_id: "ui.hud_plus".to_owned(),
        })
        .expect("move ui.hud_plus up");
    assert_eq!(
        moved.intent,
        ModProfileEditorIntent::LoadOrderChanged {
            profile_id: "profile_standard".to_owned(),
            mod_id: "ui.hud_plus".to_owned(),
            from_index: 1,
            to_index: 0,
        }
    );
    assert!(moved.view.selected_has_unapplied_changes);
    assert_eq!(
        moved.view.selected_lockfile_health,
        LockfileHealth::DriftWarning
    );
    assert_eq!(moved.view.selected_mods[0].mod_id, "ui.hud_plus");
    assert_eq!(moved.view.selected_mods[0].load_index, 0);
    assert!(moved.view.selected_mods[0].is_dirty);
    assert!(
        moved.view.selected_mods[0]
            .badges
            .iter()
            .any(|b| b.kind == ModProfileEntryBadgeKind::DependencyOrderViolation)
    );
    assert!(
        moved
            .view
            .lockfile_diffs
            .iter()
            .any(|d| d.kind == LockfileDiffKind::LoadOrderDrift && d.mod_id == "ui.hud_plus")
    );

    // 启用 audio.ambient 并发出应用与锁文件重算意图
    let enabled = vm
        .dispatch(ModProfileEditorAction::ToggleModEnabled {
            mod_id: "audio.ambient".to_owned(),
        })
        .expect("enable audio.ambient");
    assert!(matches!(
        enabled.intent,
        ModProfileEditorIntent::ModEnabledChanged {
            ref mod_id,
            enabled: true,
            ..
        } if mod_id == "audio.ambient"
    ));

    let apply_outcome = vm
        .dispatch(ModProfileEditorAction::RequestApplyChanges)
        .expect("request apply changes");
    assert!(matches!(
        apply_outcome.intent,
        ModProfileEditorIntent::ApplyProfileChanges {
            ref profile_id,
            ref enabled_mod_ids,
            ..
        } if profile_id == "profile_standard" && enabled_mod_ids.len() == 3
    ));

    let recompute_outcome = vm
        .dispatch(ModProfileEditorAction::RequestRecomputeLockfile)
        .expect("request recompute lockfile");
    assert!(matches!(
        recompute_outcome.intent,
        ModProfileEditorIntent::RecomputeLockfile {
            ref profile_id,
            current_health: LockfileHealth::DriftWarning,
            ..
        } if profile_id == "profile_standard"
    ));

    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 2);
    assert!(vm.pending_intents().is_empty());

    // 重置未应用修改后恢复干净状态
    let reset = vm
        .dispatch(ModProfileEditorAction::ResetSelectedChanges)
        .expect("reset changes");
    assert!(!reset.view.selected_has_unapplied_changes);
    assert_eq!(reset.view.selected_lockfile_health, LockfileHealth::Clean);
    assert_eq!(reset.view.total_lockfile_diff_count, 0);
}

#[test]
fn lockfile_drift_tamper_projection_and_filtering_work_accurately() {
    let mut vm = ModProfileEditorViewModel::from_profiles(&build_profile_fixture())
        .expect("build profile editor view model");
    vm.dispatch(ModProfileEditorAction::SelectProfile {
        profile_id: "profile_tampered".to_owned(),
    })
    .expect("select tampered");

    let full = vm.project_view();
    assert_eq!(
        full.selected_lockfile_health,
        LockfileHealth::IntegrityError
    );
    // 覆盖全部 5 类锁文件差异：MissingInCurrent, UnregisteredInLockfile, VersionMismatch, DigestTampered, LoadOrderDrift
    for expected_kind in LockfileDiffKind::ALL {
        assert!(
            full.lockfile_diffs.iter().any(|d| d.kind == expected_kind),
            "expected diff kind {:?} in lockfile_diffs",
            expected_kind
        );
    }

    // 校验条目徽章包含依赖缺失、依赖顺序倒置、不兼容冲突与摘要篡改
    let ai_entry = full
        .selected_mods
        .iter()
        .find(|m| m.mod_id == "gameplay.ai")
        .expect("gameplay.ai present");
    assert!(
        ai_entry
            .badges
            .iter()
            .any(|b| b.kind == ModProfileEntryBadgeKind::DependencyOrderViolation)
    );
    assert!(
        ai_entry
            .badges
            .iter()
            .any(|b| b.kind == ModProfileEntryBadgeKind::IncompatibleMod)
    );

    let core_entry = full
        .selected_mods
        .iter()
        .find(|m| m.mod_id == "core.framework")
        .expect("core.framework present");
    assert!(
        core_entry
            .badges
            .iter()
            .any(|b| b.kind == ModProfileEntryBadgeKind::LockfileTampered)
    );

    // 按 Error 严重度 + 关键词过滤
    let filtered = vm
        .dispatch(ModProfileEditorAction::SetFilter {
            filter: ModProfileEditorFilter::new()
                .with_min_severity(ModProfileDiffSeverity::Error)
                .with_keyword("FRAMEWORK"),
        })
        .expect("set filter")
        .view;
    assert_eq!(filtered.selected_visible_mod_count, 1);
    assert_eq!(filtered.selected_mods[0].mod_id, "core.framework");
    assert_eq!(filtered.visible_lockfile_diff_count, 1);
    assert_eq!(
        filtered.lockfile_diffs[0].kind,
        LockfileDiffKind::DigestTampered
    );

    // 按差异类型过滤
    let missing_only = vm
        .dispatch(ModProfileEditorAction::SetFilter {
            filter: ModProfileEditorFilter::new()
                .with_diff_kind(LockfileDiffKind::MissingInCurrent),
        })
        .expect("set diff kind filter")
        .view;
    assert_eq!(missing_only.visible_lockfile_diff_count, 1);
    assert_eq!(missing_only.lockfile_diffs[0].mod_id, "removed.shader");
}

#[test]
fn cross_input_order_determinism_holds_byte_for_byte() {
    let forward = build_profile_fixture();
    let mut reversed = forward.clone();
    reversed.reverse();
    for profile in &mut reversed {
        profile.mods.reverse();
        if let Some(lock) = &mut profile.lockfile_entries {
            lock.reverse();
        }
    }

    let vm_a = ModProfileEditorViewModel::from_profiles(&forward).expect("vm_a");
    let vm_b = ModProfileEditorViewModel::from_profiles(&reversed).expect("vm_b");

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(vm_a.state_digest_hex(), vm_b.state_digest_hex());

    let view_a = vm_a.project_view();
    let view_b = vm_b.project_view();
    assert_eq!(view_a, view_b);
    assert_eq!(view_a.digest_blake3, view_b.digest_blake3);
    assert_eq!(
        format_mod_profile_editor_view_json(&view_a),
        format_mod_profile_editor_view_json(&view_b)
    );
    assert_eq!(
        format_mod_profile_editor_view_ron(&view_a),
        format_mod_profile_editor_view_ron(&view_b)
    );
}

#[test]
fn ron_json_roundtrip_into_buffer_reuse_and_strict_validation_are_exact() {
    let mut vm = ModProfileEditorViewModel::from_profiles(&build_profile_fixture())
        .expect("build profile editor view model");
    vm.dispatch(ModProfileEditorAction::SelectProfile {
        profile_id: "profile_tampered".to_owned(),
    })
    .expect("select tampered");
    let view = vm.project_view();
    assert!(view.verify_digest());

    // *_into 脏缓冲复用逐字节一致（digest_hex / JSON / RON）
    let mut hex_buf = String::from("STALE_HEX_PREFIX");
    view.digest_hex_into(&mut hex_buf);
    assert_eq!(hex_buf, view.digest_hex());

    let mut state_hex_buf = String::from("STALE_STATE_HEX");
    vm.state_digest_hex_into(&mut state_hex_buf);
    assert_eq!(state_hex_buf, vm.state_digest_hex());

    let json = format_mod_profile_editor_view_json(&view);
    let mut json_buf = String::from("DIRTY_JSON_BUFFER_CONTENT");
    format_mod_profile_editor_view_json_into(&view, &mut json_buf);
    assert_eq!(json, json_buf);
    format_mod_profile_editor_view_json_into(&view, &mut json_buf);
    assert_eq!(json, json_buf);
    assert!(!json.contains('\r'));
    let parsed_json =
        parse_mod_profile_editor_view_json_strict(&json).expect("strict json roundtrip");
    assert_eq!(parsed_json, view);

    let ron = format_mod_profile_editor_view_ron(&view);
    let mut ron_buf = String::from("DIRTY_RON_BUFFER_CONTENT");
    format_mod_profile_editor_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    format_mod_profile_editor_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(!ron.contains('\r'));
    let parsed_ron = parse_mod_profile_editor_view_ron_strict(&ron).expect("strict ron roundtrip");
    assert_eq!(parsed_ron, view);

    // 严格校验：版本不匹配
    let bad_ver_json = json.replacen("\"schema_version\": 1,", "\"schema_version\": 42,", 1);
    assert_eq!(
        parse_mod_profile_editor_view_json_strict(&bad_ver_json),
        Err(ModProfileEditorCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 42,
        })
    );
    let bad_ver_ron = ron.replacen("schema_version: 1,", "schema_version: 42,", 1);
    assert_eq!(
        parse_mod_profile_editor_view_ron_strict(&bad_ver_ron),
        Err(ModProfileEditorCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 42,
        })
    );

    // 严格校验：未知字段拒绝
    let extra_json = json.replacen(
        "\"view_revision\": 1,",
        "\"view_revision\": 1,\n  \"rogue_extra\": true,",
        1,
    );
    assert!(matches!(
        parse_mod_profile_editor_view_json_strict(&extra_json),
        Err(ModProfileEditorCodecError::UnknownField { field, .. }) if field == "rogue_extra"
    ));
    let extra_ron = ron.replacen(
        "view_revision: 1,",
        "view_revision: 1,\n    rogue_extra: true,",
        1,
    );
    assert!(matches!(
        parse_mod_profile_editor_view_ron_strict(&extra_ron),
        Err(ModProfileEditorCodecError::UnknownField { field, .. }) if field == "rogue_extra"
    ));

    // 严格校验：指纹篡改拒绝
    let tampered_json = json.replacen(
        &view.digest_hex(),
        "0000000000000000000000000000000000000000000000000000000000000000",
        1,
    );
    assert!(matches!(
        parse_mod_profile_editor_view_json_strict(&tampered_json),
        Err(ModProfileEditorCodecError::DigestMismatch {
            context: "ModProfileEditorView",
            ..
        })
    ));
}
