use unbound_engine_ui::{
    MOD_MANAGER_DIFF_DIGEST_DOMAIN, MOD_MANAGER_SNAPSHOT_DIGEST_DOMAIN,
    MOD_MANAGER_STATE_DIGEST_DOMAIN, MOD_MANAGER_VIEW_SCHEMA_VERSION, ModChangeKind,
    ModConflictKind, ModConflictLevelFilter, ModConflictSeverity, ModEditError, ModEditOp,
    ModEntryDescriptor, ModListFilter, ModManagerViewState, ModReloadPolicy, ModStatusFilter,
    format_mod_draft_diff_json, format_mod_draft_diff_json_into, format_mod_manager_snapshot_json,
    format_mod_manager_snapshot_json_into,
};

fn build_catalog_fixture() -> Vec<ModEntryDescriptor> {
    vec![
        ModEntryDescriptor::new("core.runtime", "Core Runtime", "1.0.0")
            .with_author("Unbound Team")
            .with_load_order_hint(10)
            .with_reload_policy(ModReloadPolicy::FullRestart)
            .with_tags(["core", "engine"]),
        ModEntryDescriptor::new("lib.ui_kit", "UI Kit Library", "1.2.0")
            .with_author("Atelier")
            .with_load_order_hint(20)
            .with_reload_policy(ModReloadPolicy::HotReload)
            .with_dependency("core.runtime")
            .with_tags(["ui", "library"]),
        ModEntryDescriptor::new("hud.minimal", "Minimal HUD", "2.0.1")
            .with_author("Lin")
            .with_load_order_hint(30)
            .with_reload_policy(ModReloadPolicy::HotReload)
            .with_dependencies(["core.runtime", "lib.ui_kit"])
            .with_override_keys(["ui/hud/healthbar.ron", "ui/hud/minimap.ron"])
            .with_tags(["hud", "theme"]),
        ModEntryDescriptor::new("hud.cyber", "Cyberpunk HUD", "0.9.5")
            .with_author("Kaito")
            .with_load_order_hint(40)
            .with_reload_policy(ModReloadPolicy::HotReload)
            .with_dependency("lib.ui_kit")
            .with_override_key("ui/hud/healthbar.ron")
            .with_tags(["hud", "neon"]),
        ModEntryDescriptor::new("meta.credits", "Community Credits", "1.0.0")
            .with_author("Community")
            .with_enabled(false)
            .with_load_order_hint(50)
            .with_reload_policy(ModReloadPolicy::None)
            .with_tag("metadata"),
    ]
}

#[test]
fn load_order_reordering_and_error_guards_behave_deterministically() {
    assert_eq!(MOD_MANAGER_VIEW_SCHEMA_VERSION, 1);
    assert_eq!(
        MOD_MANAGER_STATE_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-manager-state.v1"
    );
    assert_eq!(
        MOD_MANAGER_SNAPSHOT_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-manager-snapshot.v1"
    );
    assert_eq!(
        MOD_MANAGER_DIFF_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-manager-diff.v1"
    );

    let mut state = ModManagerViewState::from_descriptors(&build_catalog_fixture());
    assert_eq!(state.len(), 5);
    assert!(!state.is_empty());
    assert_eq!(
        state.committed_order(),
        vec![
            "core.runtime",
            "lib.ui_kit",
            "hud.minimal",
            "hud.cyber",
            "meta.credits",
        ]
    );

    // 未开启草稿时所有编辑与提交均返回 NoActiveDraft
    assert_eq!(
        state.apply_edit(ModEditOp::MoveUp {
            mod_id: "hud.cyber".to_owned(),
        }),
        Err(ModEditError::NoActiveDraft)
    );
    assert_eq!(state.commit(), Err(ModEditError::NoActiveDraft));
    assert!(!state.discard());

    // 开启草稿并验证边界空操作与错误保护
    assert!(state.begin_draft());
    assert!(!state.begin_draft());
    assert_eq!(
        state.apply_edit(ModEditOp::MoveUp {
            mod_id: "core.runtime".to_owned(),
        }),
        Ok(false)
    );
    assert_eq!(
        state.apply_edit(ModEditOp::MoveToTop {
            mod_id: "core.runtime".to_owned(),
        }),
        Ok(false)
    );
    assert_eq!(
        state.apply_edit(ModEditOp::MoveDown {
            mod_id: "meta.credits".to_owned(),
        }),
        Ok(false)
    );
    assert_eq!(
        state.apply_edit(ModEditOp::MoveToBottom {
            mod_id: "meta.credits".to_owned(),
        }),
        Ok(false)
    );
    assert_eq!(
        state.apply_edit(ModEditOp::MoveToIndex {
            mod_id: "hud.cyber".to_owned(),
            target_index: 5,
        }),
        Err(ModEditError::IndexOutOfBounds { index: 5, len: 5 })
    );
    assert_eq!(
        state.apply_edit(ModEditOp::ToggleEnabled {
            mod_id: "unknown.mod".to_owned(),
        }),
        Err(ModEditError::ModNotFound("unknown.mod".to_owned()))
    );

    // 执行上移、下移、置顶、置底与指定索引重排
    assert_eq!(
        state.apply_edit(ModEditOp::MoveToTop {
            mod_id: "hud.cyber".to_owned(),
        }),
        Ok(true)
    );
    assert_eq!(
        state.active_order(),
        vec![
            "hud.cyber",
            "core.runtime",
            "lib.ui_kit",
            "hud.minimal",
            "meta.credits",
        ]
    );

    assert_eq!(
        state.apply_edit(ModEditOp::MoveDown {
            mod_id: "hud.cyber".to_owned(),
        }),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(ModEditOp::MoveToBottom {
            mod_id: "lib.ui_kit".to_owned(),
        }),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(ModEditOp::MoveToIndex {
            mod_id: "lib.ui_kit".to_owned(),
            target_index: 1,
        }),
        Ok(true)
    );
    assert_eq!(
        state.active_order(),
        vec![
            "core.runtime",
            "lib.ui_kit",
            "hud.cyber",
            "hud.minimal",
            "meta.credits",
        ]
    );
    // 已提交顺序不受草稿变更污染
    assert_eq!(
        state.committed_order(),
        vec![
            "core.runtime",
            "lib.ui_kit",
            "hud.minimal",
            "hud.cyber",
            "meta.credits",
        ]
    );
}

#[test]
fn conflict_badges_aggregate_dependencies_incompatibilities_and_overrides() {
    let descriptors = vec![
        ModEntryDescriptor::new("mod.alpha", "Alpha", "1.0.0")
            .with_load_order_hint(10)
            .with_dependency("mod.beta")
            .with_dependency("mod.missing")
            .with_dependency("mod.alpha")
            .with_incompatibility("mod.gamma")
            .with_override_key("assets/ui/button.png"),
        ModEntryDescriptor::new("mod.beta", "Beta", "1.0.0")
            .with_load_order_hint(20)
            .with_override_key("assets/ui/button.png"),
        ModEntryDescriptor::new("mod.gamma", "Gamma", "1.0.0")
            .with_load_order_hint(30)
            .with_dependency("mod.disabled_dep")
            .with_override_key("assets/ui/button.png"),
        ModEntryDescriptor::new("mod.disabled_dep", "Disabled Dep", "1.0.0")
            .with_enabled(false)
            .with_load_order_hint(40),
    ];

    let mut state = ModManagerViewState::from_descriptors(&descriptors);
    let snap = state.view_snapshot(&ModListFilter::new());

    assert!(!snap.conflict_summary.is_clean());
    assert_eq!(
        snap.conflict_summary.max_severity,
        ModConflictSeverity::Error
    );
    assert_eq!(
        snap.conflict_summary
            .counts_by_kind
            .get(&ModConflictKind::SelfDependency),
        Some(&1)
    );
    assert_eq!(
        snap.conflict_summary
            .counts_by_kind
            .get(&ModConflictKind::MissingDependency),
        Some(&1)
    );
    assert_eq!(
        snap.conflict_summary
            .counts_by_kind
            .get(&ModConflictKind::DisabledDependency),
        Some(&1)
    );
    assert_eq!(
        snap.conflict_summary
            .counts_by_kind
            .get(&ModConflictKind::LoadOrderDependencyViolation),
        Some(&1)
    );
    assert_eq!(
        snap.conflict_summary
            .counts_by_kind
            .get(&ModConflictKind::IncompatibleMod),
        Some(&1)
    );
    // 3 个启用 Mod 共同覆写同一资源键 -> 每个 Mod 与其余 2 个产生对端冲突，共 6 条
    assert_eq!(
        snap.conflict_summary
            .counts_by_kind
            .get(&ModConflictKind::OverrideConflict),
        Some(&6)
    );
    assert_eq!(snap.conflict_summary.affected_mod_count, 3);

    // 验证单条 Mod 徽章聚合与禁用 Mod 不产生冲突
    let alpha = &snap.items[0];
    assert_eq!(alpha.mod_id, "mod.alpha");
    assert_eq!(alpha.badge.max_severity, ModConflictSeverity::Error);
    assert_eq!(alpha.badge.error_count, 3);
    assert_eq!(alpha.badge.warning_count, 3);

    let disabled_dep = &snap.items[3];
    assert_eq!(disabled_dep.mod_id, "mod.disabled_dep");
    assert!(disabled_dep.badge.is_clean());

    // 在草稿中把 mod.beta 置顶并禁用 mod.gamma，验证顺序冲突与不兼容冲突实时消解
    state.begin_draft();
    state
        .apply_edit(ModEditOp::MoveToTop {
            mod_id: "mod.beta".to_owned(),
        })
        .expect("move beta to top");
    state
        .apply_edit(ModEditOp::SetEnabled {
            mod_id: "mod.gamma".to_owned(),
            enabled: false,
        })
        .expect("disable gamma");

    let updated = state.conflict_summary();
    assert_eq!(
        updated
            .counts_by_kind
            .get(&ModConflictKind::LoadOrderDependencyViolation),
        None
    );
    assert_eq!(
        updated
            .counts_by_kind
            .get(&ModConflictKind::IncompatibleMod),
        None
    );
    assert_eq!(
        updated
            .counts_by_kind
            .get(&ModConflictKind::DisabledDependency),
        None
    );
    // 仅剩 alpha 与 beta 共享覆写键 -> 2 条覆写冲突
    assert_eq!(
        updated
            .counts_by_kind
            .get(&ModConflictKind::OverrideConflict),
        Some(&2)
    );
}

#[test]
fn filters_combine_status_conflict_level_and_case_insensitive_keyword() {
    let mut state = ModManagerViewState::from_descriptors(&build_catalog_fixture());
    state.begin_draft();
    state
        .apply_edit(ModEditOp::SetEnabled {
            mod_id: "meta.credits".to_owned(),
            enabled: true,
        })
        .expect("enable credits");
    state
        .apply_edit(ModEditOp::MoveUp {
            mod_id: "hud.cyber".to_owned(),
        })
        .expect("move hud.cyber up");

    // 按状态：仅脏条目
    let dirty_only =
        state.view_snapshot(&ModListFilter::new().with_status(ModStatusFilter::DirtyOnly));
    let dirty_ids: Vec<&str> = dirty_only
        .items
        .iter()
        .map(|item| item.mod_id.as_str())
        .collect();
    assert_eq!(dirty_ids, vec!["hud.cyber", "hud.minimal", "meta.credits"]);
    // 即使筛选后只显示子集，全局 conflict_summary 仍反映完整活动列表
    assert_eq!(dirty_only.total_mod_count, 5);
    assert_eq!(dirty_only.visible_mod_count, 3);
    assert_eq!(
        dirty_only.conflict_summary.max_severity,
        ModConflictSeverity::Warning
    );

    // 按冲突级别 + 关键词（不区分大小写，匹配标签与作者）
    let neon_conflicts = state.view_snapshot(
        &ModListFilter::new()
            .with_status(ModStatusFilter::EnabledOnly)
            .with_conflict_level(ModConflictLevelFilter::WarningOrHigher)
            .with_keyword("  NEON  "),
    );
    assert_eq!(neon_conflicts.visible_mod_count, 1);
    assert_eq!(neon_conflicts.items[0].mod_id, "hud.cyber");

    let clean_core = state.view_snapshot(
        &ModListFilter::new()
            .with_conflict_level(ModConflictLevelFilter::CleanOnly)
            .with_keyword("unbound team"),
    );
    assert_eq!(clean_core.visible_mod_count, 1);
    assert_eq!(clean_core.items[0].mod_id, "core.runtime");
}

#[test]
fn draft_diff_reload_requirements_commit_and_rollback_semantics() {
    let mut state = ModManagerViewState::from_descriptors(&build_catalog_fixture());
    let initial_hash = state.state_hash();

    // 1. 仅修改 ReloadPolicy::None 的 Mod -> 无需热重载或重启
    state.begin_draft();
    state
        .apply_edit(ModEditOp::SetEnabled {
            mod_id: "meta.credits".to_owned(),
            enabled: true,
        })
        .expect("enable meta.credits");
    let diff_none = state.diff_against_committed();
    assert!(diff_none.has_changes);
    assert_eq!(diff_none.reload_requirement, ModReloadPolicy::None);
    assert!(!diff_none.requires_hot_reload);
    assert!(!diff_none.requires_restart);
    assert_eq!(diff_none.changes.len(), 1);
    assert_eq!(diff_none.changes[0].kind, ModChangeKind::Enabled);

    // 2. 追加 HotReload Mod 的重排与禁用 -> 升级为 HotReload
    state
        .apply_edit(ModEditOp::MoveUp {
            mod_id: "hud.cyber".to_owned(),
        })
        .expect("move hud.cyber up");
    state
        .apply_edit(ModEditOp::SetEnabled {
            mod_id: "hud.minimal".to_owned(),
            enabled: false,
        })
        .expect("disable hud.minimal");
    let diff_hot = state.diff_against_committed();
    assert_eq!(diff_hot.reload_requirement, ModReloadPolicy::HotReload);
    assert!(diff_hot.requires_hot_reload);
    assert!(!diff_hot.requires_restart);

    // 3. 进一步移动 FullRestart Mod -> 升级为 FullRestart
    state
        .apply_edit(ModEditOp::MoveDown {
            mod_id: "core.runtime".to_owned(),
        })
        .expect("move core.runtime down");
    let diff_restart = state.diff_against_committed();
    assert_eq!(
        diff_restart.reload_requirement,
        ModReloadPolicy::FullRestart
    );
    assert!(!diff_restart.requires_hot_reload);
    assert!(diff_restart.requires_restart);

    // 4. 回滚草稿后状态哈希与修订号完全恢复
    assert!(state.discard());
    assert_eq!(state.state_hash(), initial_hash);
    assert_eq!(state.committed_revision(), 0);
    assert!(state.diff_against_committed().is_empty());

    // 5. 空变更提交不递增修订号
    state.begin_draft();
    state
        .apply_edit(ModEditOp::ToggleEnabled {
            mod_id: "hud.cyber".to_owned(),
        })
        .expect("toggle once");
    state
        .apply_edit(ModEditOp::ToggleEnabled {
            mod_id: "hud.cyber".to_owned(),
        })
        .expect("toggle back");
    let noop_commit = state.commit().expect("commit noop draft");
    assert!(!noop_commit.applied_changes);
    assert_eq!(noop_commit.previous_revision, 0);
    assert_eq!(noop_commit.new_revision, 0);
    assert_eq!(noop_commit.state_hash_blake3, initial_hash);

    // 6. 有效变更提交递增修订号并固化状态
    state.begin_draft();
    state
        .apply_edit(ModEditOp::SetEnabled {
            mod_id: "meta.credits".to_owned(),
            enabled: true,
        })
        .expect("enable meta.credits");
    state
        .apply_edit(ModEditOp::MoveToTop {
            mod_id: "meta.credits".to_owned(),
        })
        .expect("move meta.credits to top");
    let applied = state.commit().expect("commit real changes");
    assert!(applied.applied_changes);
    assert_eq!(applied.previous_revision, 0);
    assert_eq!(applied.new_revision, 1);
    assert_eq!(applied.diff.changes[0].mod_id, "meta.credits");
    assert_eq!(
        applied.diff.changes[0].kind,
        ModChangeKind::EnabledAndReordered
    );
    assert_eq!(
        applied.diff.reload_requirement,
        ModReloadPolicy::FullRestart
    );
    assert_eq!(applied.state_hash_hex(), state.state_hash_hex());
    assert_eq!(state.committed_order()[0], "meta.credits");
}

#[test]
fn cross_order_inputs_and_reused_buffers_produce_byte_identical_hashes_and_lf_json() {
    let fixture_a = vec![
        ModEntryDescriptor::new("mod.one", "Mod \"One\" \\ Alpha", "1.0.0")
            .with_author("Author\nA")
            .with_load_order_hint(10)
            .with_dependencies(["dep.z", "dep.a"])
            .with_override_keys(["k/2", "k/1"])
            .with_tags(["zeta", "alpha"]),
        ModEntryDescriptor::new("mod.two", "Mod Two", "2.0.0")
            .with_author("Author B")
            .with_load_order_hint(20)
            .with_override_keys(["k/1", "k/2"])
            .with_tags(["beta"]),
    ];
    let fixture_b = vec![
        ModEntryDescriptor::new("mod.two", "Mod Two", "2.0.0")
            .with_author("Author B")
            .with_load_order_hint(20)
            .with_override_keys(["k/2", "k/1"])
            .with_tags(["beta"]),
        ModEntryDescriptor::new("mod.one", "Mod \"One\" \\ Alpha", "1.0.0")
            .with_author("Author\nA")
            .with_load_order_hint(10)
            .with_dependencies(["dep.a", "dep.z"])
            .with_override_keys(["k/1", "k/2"])
            .with_tags(["alpha", "zeta"]),
    ];

    let mut state_a = ModManagerViewState::from_descriptors(&fixture_a);
    let mut state_b = ModManagerViewState::from_descriptors(&fixture_b);
    assert_eq!(state_a.state_hash(), state_b.state_hash());

    state_a.begin_draft();
    state_b.begin_draft();
    state_a
        .apply_edit(ModEditOp::MoveToTop {
            mod_id: "mod.two".to_owned(),
        })
        .expect("move a");
    state_b
        .apply_edit(ModEditOp::MoveToTop {
            mod_id: "mod.two".to_owned(),
        })
        .expect("move b");
    assert_eq!(state_a.state_hash(), state_b.state_hash());

    let snap_a = state_a.view_snapshot(&ModListFilter::new());
    let snap_b = state_b.view_snapshot(&ModListFilter::new());
    assert_eq!(snap_a.digest_blake3, snap_b.digest_blake3);
    assert_eq!(snap_a.to_json(), snap_b.to_json());

    let diff_a = state_a.diff_against_committed();
    let diff_b = state_b.diff_against_committed();
    assert_eq!(diff_a.digest_blake3, diff_b.digest_blake3);
    assert_eq!(diff_a.to_json(), diff_b.to_json());

    // 复用脏缓冲区输出逐字节一致且严格 LF 换行、正确转义特殊字符
    let mut hex_buf = String::from("STALE_HEX_CONTENT");
    state_a.state_hash_hex_into(&mut hex_buf);
    assert_eq!(hex_buf, state_a.state_hash_hex());
    snap_a.digest_hex_into(&mut hex_buf);
    assert_eq!(hex_buf, snap_a.digest_hex());
    diff_a.digest_hex_into(&mut hex_buf);
    assert_eq!(hex_buf, diff_a.digest_hex());

    let mut json_buf = String::from("STALE_JSON_CONTENT\r\n");
    format_mod_manager_snapshot_json_into(&snap_a, &mut json_buf);
    assert_eq!(json_buf, format_mod_manager_snapshot_json(&snap_a));
    assert!(!json_buf.contains('\r'));
    assert!(json_buf.ends_with('\n'));
    assert!(json_buf.contains("Mod \\\"One\\\" \\\\ Alpha"));
    assert!(json_buf.contains("Author\\nA"));

    json_buf.push_str("TRAILING_DIRTY_BYTES");
    format_mod_draft_diff_json_into(&diff_a, &mut json_buf);
    assert_eq!(json_buf, format_mod_draft_diff_json(&diff_a));
    assert!(!json_buf.contains('\r'));
    assert!(json_buf.ends_with('\n'));
}
