use unbound_engine_ui::{
    MOD_QUARANTINE_DISCARD_TOKEN_DOMAIN, MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN,
    MOD_QUARANTINE_PREVIEW_DIGEST_DOMAIN, MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN,
    MOD_QUARANTINE_STATE_DIGEST_DOMAIN, MOD_QUARANTINE_VIEW_SCHEMA_VERSION, ModCompatibilityIssue,
    ModQuarantineAction, ModQuarantineActionError, ModQuarantineActionOutcome,
    ModQuarantineCodecError, ModQuarantineFilter, ModQuarantineIntent, ModQuarantineViewModel,
    QuarantineReason, QuarantineRiskLevel, QuarantineSortOrder, QuarantinedSaveInput,
    RecoveryReadiness, compute_discard_confirmation_token, format_mod_quarantine_snapshot_json,
    format_mod_quarantine_snapshot_json_into, format_mod_quarantine_snapshot_ron,
    format_mod_quarantine_snapshot_ron_into, parse_mod_quarantine_snapshot_json_strict,
    parse_mod_quarantine_snapshot_ron_strict,
};

fn build_quarantine_fixture() -> Vec<QuarantinedSaveInput> {
    vec![
        QuarantinedSaveInput::new("slot_01_order", "save_campaign_01", "ui.save.slot.order")
            .with_save_revision(11)
            .with_quarantined_tick(410)
            .with_issue(
                ModCompatibilityIssue::new("hud.minimal", QuarantineReason::LoadOrderMismatch)
                    .with_load_indices(Some(2), Some(6)),
            ),
        QuarantinedSaveInput::new("slot_02_drift", "save_campaign_02", "ui.save.slot.drift")
            .with_save_revision(24)
            .with_quarantined_tick(520)
            .with_issue(
                ModCompatibilityIssue::new("gameplay.balance", QuarantineReason::VersionDrift)
                    .with_versions(Some("1.0.0"), Some("1.3.2")),
            )
            .with_issue(
                ModCompatibilityIssue::new("cosmetic.hats", QuarantineReason::MissingMod)
                    .with_versions(Some("0.5.0"), None),
            ),
        QuarantinedSaveInput::new(
            "slot_03_required_missing",
            "save_campaign_03",
            "ui.save.slot.required_missing",
        )
        .with_save_revision(33)
        .with_quarantined_tick(490)
        .with_issue(
            ModCompatibilityIssue::new("core.overhaul", QuarantineReason::MissingMod)
                .with_versions(Some("2.1.0"), None)
                .with_required_for_save(true),
        )
        .with_issue(
            ModCompatibilityIssue::new("hud.minimal", QuarantineReason::LoadOrderMismatch)
                .with_load_indices(Some(1), Some(3)),
        ),
        QuarantinedSaveInput::new(
            "slot_04_integrity",
            "save_campaign_04",
            "ui.save.slot.integrity",
        )
        .with_save_revision(40)
        .with_quarantined_tick(600)
        .with_issue(
            ModCompatibilityIssue::new("world.biomes", QuarantineReason::IntegrityHashMismatch)
                .with_versions(Some("3.0.0"), Some("3.0.0")),
        ),
        QuarantinedSaveInput::new("slot_05_schema", "save_campaign_05", "ui.save.slot.schema")
            .with_save_revision(7)
            .with_quarantined_tick(700)
            .with_reason(QuarantineReason::SchemaIncompatible)
            .with_issue(
                ModCompatibilityIssue::new("engine.save_v1", QuarantineReason::SchemaIncompatible)
                    .with_versions(Some("schema.v1"), Some("schema.v3")),
            ),
    ]
}

#[test]
fn multi_reason_projection_sorting_and_filtering_work_deterministically() {
    assert_eq!(MOD_QUARANTINE_VIEW_SCHEMA_VERSION, 1);
    assert_eq!(
        MOD_QUARANTINE_STATE_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-quarantine-state.v1"
    );
    assert_eq!(
        MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-quarantine-entry.v1"
    );
    assert_eq!(
        MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-quarantine-snapshot.v1"
    );
    assert_eq!(
        MOD_QUARANTINE_PREVIEW_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-quarantine-preview.v1"
    );
    assert_eq!(
        MOD_QUARANTINE_DISCARD_TOKEN_DOMAIN,
        "unbound-engine-ui.mod-quarantine-discard-token.v1"
    );

    let mut vm = ModQuarantineViewModel::from_entries(&build_quarantine_fixture())
        .expect("build quarantine view model");
    assert_eq!(vm.len(), 5);
    assert!(!vm.is_empty());

    let default_snap = vm.snapshot();
    assert_eq!(default_snap.summary.total_entries, 5);
    assert_eq!(default_snap.summary.visible_entries, 5);
    assert_eq!(default_snap.summary.auto_recoverable_count, 1);
    assert_eq!(default_snap.summary.migratable_count, 1);
    assert_eq!(default_snap.summary.manual_repair_count, 2);
    assert_eq!(default_snap.summary.unrecoverable_count, 1);
    assert_eq!(
        default_snap
            .summary
            .counts_by_risk
            .get(&QuarantineRiskLevel::Critical),
        Some(&3)
    );
    assert_eq!(
        default_snap
            .summary
            .counts_by_reason
            .get(&QuarantineReason::MissingMod),
        Some(&2)
    );

    // 默认排序：风险等级降序 -> 隔离逻辑刻降序 -> 槽位 ID 升序
    let default_order: Vec<&str> = default_snap
        .entries
        .iter()
        .map(|entry| entry.slot_id.as_str())
        .collect();
    assert_eq!(
        default_order,
        vec![
            "slot_05_schema",
            "slot_04_integrity",
            "slot_03_required_missing",
            "slot_02_drift",
            "slot_01_order",
        ]
    );

    // 切换为可恢复性优先排序
    vm.dispatch(ModQuarantineAction::SetSortOrder {
        sort_order: QuarantineSortOrder::ReadinessThenRiskDesc,
    })
    .expect("set readiness sort order");
    let readiness_snap = vm.snapshot();
    let readiness_order: Vec<&str> = readiness_snap
        .entries
        .iter()
        .map(|entry| entry.slot_id.as_str())
        .collect();
    assert_eq!(
        readiness_order,
        vec![
            "slot_01_order",
            "slot_02_drift",
            "slot_03_required_missing",
            "slot_04_integrity",
            "slot_05_schema",
        ]
    );

    // 按原因 + 最低风险 + 关键词组合过滤
    vm.dispatch(ModQuarantineAction::SetFilter {
        filter: ModQuarantineFilter::new()
            .with_min_risk_level(QuarantineRiskLevel::High)
            .with_reason(QuarantineReason::MissingMod)
            .with_keyword("OVERHAUL"),
    })
    .expect("set combined filter");
    let filtered = vm.snapshot();
    assert_eq!(filtered.summary.total_entries, 5);
    assert_eq!(filtered.summary.visible_entries, 1);
    assert_eq!(filtered.entries[0].slot_id, "slot_03_required_missing");
    assert!(
        filtered.entries[0]
            .missing_mod_ids
            .contains("core.overhaul")
    );
    assert!(
        filtered.entries[0]
            .conflicting_mod_ids
            .contains("hud.minimal")
    );

    // 切换为槽位升序并清空过滤
    vm.dispatch(ModQuarantineAction::SetFilter {
        filter: ModQuarantineFilter::new(),
    })
    .expect("clear filter");
    vm.dispatch(ModQuarantineAction::SetSortOrder {
        sort_order: QuarantineSortOrder::SlotIdAsc,
    })
    .expect("sort by slot asc");
    let slot_asc_snap = vm.snapshot();
    let slot_asc: Vec<&str> = slot_asc_snap
        .entries
        .iter()
        .map(|entry| entry.slot_id.as_str())
        .collect();
    assert_eq!(
        slot_asc,
        vec![
            "slot_01_order",
            "slot_02_drift",
            "slot_03_required_missing",
            "slot_04_integrity",
            "slot_05_schema",
        ]
    );
}

#[test]
fn recovery_preview_safe_recover_and_discard_confirmation_gate_enforced() {
    let mut vm = ModQuarantineViewModel::from_entries(&build_quarantine_fixture())
        .expect("build quarantine view model");

    let rev_before_preview = vm.view_revision();
    let preview_outcome = vm
        .dispatch(ModQuarantineAction::PreviewRecoveryDiff {
            slot_id: "slot_02_drift".to_owned(),
        })
        .expect("preview recovery diff");
    // 只读预览不递增修订号、不产生副作用意图
    assert_eq!(vm.view_revision(), rev_before_preview);
    assert!(vm.pending_intents().is_empty());

    let ModQuarantineActionOutcome::RecoveryPreview(preview) = preview_outcome else {
        panic!("expected RecoveryPreview outcome");
    };
    assert_eq!(preview.slot_id, "slot_02_drift");
    assert_eq!(preview.readiness, RecoveryReadiness::MigratableWithReview);
    assert!(preview.can_safe_recover);
    assert!(preview.requires_backup);
    assert_eq!(
        preview.summary_loc_key,
        "ui.mod_quarantine.preview.migratable"
    );
    assert_eq!(preview.diff_items.len(), 2);
    assert_eq!(preview.preview_digest_hex().len(), 64);

    // MigratableWithReview 允许安全恢复，且强制开启备份
    let recover_outcome = vm
        .dispatch(ModQuarantineAction::RequestSafeRecover {
            slot_id: "slot_02_drift".to_owned(),
            create_backup: false,
        })
        .expect("queue safe recover");
    assert!(matches!(
        recover_outcome,
        ModQuarantineActionOutcome::IntentQueued(ModQuarantineIntent::SafeRecover {
            slot_id,
            create_backup: true,
            readiness: RecoveryReadiness::MigratableWithReview,
            ..
        }) if slot_id == "slot_02_drift"
    ));

    // ManualRepairRequired 与 Unrecoverable 均阻断安全恢复
    assert!(matches!(
        vm.dispatch(ModQuarantineAction::RequestSafeRecover {
            slot_id: "slot_03_required_missing".to_owned(),
            create_backup: true,
        }),
        Err(ModQuarantineActionError::RecoveryBlocked {
            readiness: RecoveryReadiness::ManualRepairRequired,
            ..
        })
    ));
    assert!(matches!(
        vm.dispatch(ModQuarantineAction::RequestSafeRecover {
            slot_id: "slot_05_schema".to_owned(),
            create_backup: true,
        }),
        Err(ModQuarantineActionError::RecoveryBlocked {
            readiness: RecoveryReadiness::Unrecoverable,
            ..
        })
    ));

    // 永久丢弃必须携带准确二次确认令牌，拒绝无令牌/空白令牌/错误令牌
    assert!(matches!(
        vm.dispatch(ModQuarantineAction::RequestPermanentDiscard {
            slot_id: "slot_05_schema".to_owned(),
            confirmation_token: None,
        }),
        Err(ModQuarantineActionError::ConfirmationRequired { .. })
    ));
    assert!(matches!(
        vm.dispatch(ModQuarantineAction::RequestPermanentDiscard {
            slot_id: "slot_05_schema".to_owned(),
            confirmation_token: Some("   ".to_owned()),
        }),
        Err(ModQuarantineActionError::ConfirmationRequired { .. })
    ));
    assert!(matches!(
        vm.dispatch(ModQuarantineAction::RequestPermanentDiscard {
            slot_id: "slot_05_schema".to_owned(),
            confirmation_token: Some("discard-0000000000000000".to_owned()),
        }),
        Err(ModQuarantineActionError::InvalidConfirmationToken { .. })
    ));

    let entry = vm.entry("slot_05_schema").expect("slot_05_schema exists");
    let expected_token =
        compute_discard_confirmation_token(&entry.slot_id, &entry.entry_digest_blake3);
    assert_eq!(entry.discard_confirmation_token, expected_token);

    let discard_outcome = vm
        .dispatch(ModQuarantineAction::RequestPermanentDiscard {
            slot_id: "slot_05_schema".to_owned(),
            confirmation_token: Some(expected_token.clone()),
        })
        .expect("queue permanent discard");
    assert!(matches!(
        discard_outcome,
        ModQuarantineActionOutcome::IntentQueued(ModQuarantineIntent::PermanentDiscard {
            slot_id,
            confirmation_token,
            ..
        }) if slot_id == "slot_05_schema" && confirmation_token == expected_token
    ));

    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 2);
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn ron_json_roundtrip_buffer_reuse_and_strict_validation_are_exact() {
    let mut vm = ModQuarantineViewModel::from_entries(&build_quarantine_fixture())
        .expect("build quarantine view model");
    vm.dispatch(ModQuarantineAction::SelectEntry {
        slot_id: "slot_03_required_missing".to_owned(),
    })
    .expect("select entry");
    let snap = vm.snapshot();

    // JSON 导出、脏缓冲复用与严格往返
    let json = format_mod_quarantine_snapshot_json(&snap);
    let mut json_buf = String::from("DIRTY_BUFFER_CONTENT_TO_BE_CLEARED");
    format_mod_quarantine_snapshot_json_into(&snap, &mut json_buf);
    assert_eq!(json, json_buf);
    format_mod_quarantine_snapshot_json_into(&snap, &mut json_buf);
    assert_eq!(json, json_buf);
    assert!(!json.contains('\r'));
    let parsed_json =
        parse_mod_quarantine_snapshot_json_strict(&json).expect("strict json roundtrip");
    assert_eq!(parsed_json, snap);

    // RON 导出、脏缓冲复用与严格往返
    let ron = format_mod_quarantine_snapshot_ron(&snap);
    let mut ron_buf = String::from("DIRTY_RON_BUFFER_TO_BE_CLEARED");
    format_mod_quarantine_snapshot_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    format_mod_quarantine_snapshot_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(!ron.contains('\r'));
    let parsed_ron = parse_mod_quarantine_snapshot_ron_strict(&ron).expect("strict ron roundtrip");
    assert_eq!(parsed_ron, snap);

    // 严格校验：版本不匹配
    let bad_ver_json = json.replacen("\"schema_version\": 1,", "\"schema_version\": 99,", 1);
    assert_eq!(
        parse_mod_quarantine_snapshot_json_strict(&bad_ver_json),
        Err(ModQuarantineCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
        })
    );
    let bad_ver_ron = ron.replacen("schema_version: 1,", "schema_version: 77,", 1);
    assert_eq!(
        parse_mod_quarantine_snapshot_ron_strict(&bad_ver_ron),
        Err(ModQuarantineCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 77,
        })
    );

    // 严格校验：未知字段拒绝
    let extra_field_json = json.replacen(
        "\"view_revision\": 1,",
        "\"view_revision\": 1,\n  \"unknown_extra\": 123,",
        1,
    );
    assert!(matches!(
        parse_mod_quarantine_snapshot_json_strict(&extra_field_json),
        Err(ModQuarantineCodecError::UnknownField { field, .. }) if field == "unknown_extra"
    ));
    let extra_field_ron = ron.replacen(
        "view_revision: 1,",
        "view_revision: 1,\n    unknown_extra: 123,",
        1,
    );
    assert!(matches!(
        parse_mod_quarantine_snapshot_ron_strict(&extra_field_ron),
        Err(ModQuarantineCodecError::UnknownField { field, .. }) if field == "unknown_extra"
    ));

    // 严格校验：摘要篡改拒绝
    let tampered_json = json.replacen(
        &snap.digest_hex(),
        "0000000000000000000000000000000000000000000000000000000000000000",
        1,
    );
    assert!(matches!(
        parse_mod_quarantine_snapshot_json_strict(&tampered_json),
        Err(ModQuarantineCodecError::DigestMismatch {
            context: "ModQuarantineViewSnapshot",
            ..
        })
    ));
}

#[test]
fn cross_input_order_determinism_holds_byte_for_byte() {
    let forward = build_quarantine_fixture();
    let mut reversed = forward.clone();
    reversed.reverse();
    for item in &mut reversed {
        item.issues.reverse();
    }

    let vm_a = ModQuarantineViewModel::from_entries(&forward).expect("vm_a");
    let vm_b = ModQuarantineViewModel::from_entries(&reversed).expect("vm_b");

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());

    let snap_a = vm_a.snapshot();
    let snap_b = vm_b.snapshot();
    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.digest_blake3, snap_b.digest_blake3);
    assert_eq!(
        format_mod_quarantine_snapshot_json(&snap_a),
        format_mod_quarantine_snapshot_json(&snap_b)
    );
    assert_eq!(
        format_mod_quarantine_snapshot_ron(&snap_a),
        format_mod_quarantine_snapshot_ron(&snap_b)
    );
}
