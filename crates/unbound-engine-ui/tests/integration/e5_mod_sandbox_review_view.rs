use unbound_engine_ui::{
    MOD_SANDBOX_REVIEW_DEFAULT_WARN_THRESHOLD_BPS, MOD_SANDBOX_REVIEW_PACK_DIGEST_DOMAIN,
    MOD_SANDBOX_REVIEW_QUOTA_FULL_BPS, MOD_SANDBOX_REVIEW_STATE_DIGEST_DOMAIN,
    MOD_SANDBOX_REVIEW_VIEW_DIGEST_DOMAIN, MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION, ModPackKind,
    ModSandboxPackAuditInput, ModSandboxReviewAction, ModSandboxReviewCodecError,
    ModSandboxReviewError, ModSandboxReviewFilter, ModSandboxReviewIntent,
    ModSandboxReviewViewModel, SandboxFindingSeverity, SandboxPackDisposition,
    SandboxQuotaMetricKind, SandboxQuotaPreset, SandboxQuotaUsageInput, SandboxReviewBadge,
    SandboxReviewSortOrder, SandboxReviewVerdict, SandboxViolationCategory, SandboxViolationInput,
    compute_quota_usage_bps, format_mod_sandbox_review_view_json,
    format_mod_sandbox_review_view_json_into, format_mod_sandbox_review_view_ron,
    format_mod_sandbox_review_view_ron_into, parse_mod_sandbox_review_view_json_strict,
    parse_mod_sandbox_review_view_ron_strict,
};

fn build_sandbox_review_fixture() -> Vec<ModSandboxPackAuditInput> {
    vec![
        // 1) 全绿通过的普通资产包（Standard 档位低占用，Strict 档位仍通过）
        ModSandboxPackAuditInput::new(
            "pack.01_clean_assets",
            "mod.foliage_pack",
            "1.0.0",
            ModPackKind::AssetPack,
        )
        .with_audited_preset(SandboxQuotaPreset::Standard)
        .with_audit_tick(100)
        .with_usage(
            SandboxQuotaUsageInput::new()
                .with_total_bytes(10 * 1024 * 1024)
                .with_entry_count(120)
                .with_max_single_file_bytes(2 * 1024 * 1024)
                .with_max_path_depth(4)
                .with_patch_op_count(0),
        ),
        // 2) 仅告警的普通资产包（Standard 下总字节占 85.93% >= 80% 预警阈值；Strict 下超额变阻断；Expanded 下全绿）
        ModSandboxPackAuditInput::new(
            "pack.02_warn_textures",
            "mod.hd_textures",
            "2.3.0",
            ModPackKind::AssetPack,
        )
        .with_audited_preset(SandboxQuotaPreset::Standard)
        .with_audit_tick(200)
        .with_usage(
            SandboxQuotaUsageInput::new()
                .with_total_bytes(220 * 1024 * 1024)
                .with_entry_count(1_600)
                .with_max_single_file_bytes(16 * 1024 * 1024)
                .with_max_path_depth(7)
                .with_patch_op_count(0),
        ),
        // 3) 仅告警的增量补丁包（Standard 下补丁操作数 1700/2048 = 83.00% 触发预警）
        ModSandboxPackAuditInput::new(
            "pack.03_warn_delta",
            "mod.balance_tweaks",
            "1.4.2",
            ModPackKind::DeltaPatch,
        )
        .with_base_pack_id("pack.01_clean_assets")
        .with_audited_preset(SandboxQuotaPreset::Standard)
        .with_audit_tick(260)
        .with_usage(
            SandboxQuotaUsageInput::new()
                .with_total_bytes(12 * 1024 * 1024)
                .with_entry_count(220)
                .with_max_single_file_bytes(1024 * 1024)
                .with_max_path_depth(5)
                .with_patch_op_count(1_700),
        ),
        // 4) 阻断级违规的增量补丁包（路径穿越 + 保留路径 + 摘要篡改）
        ModSandboxPackAuditInput::new(
            "pack.04_blocked_security",
            "mod.untrusted_patch",
            "0.9.9",
            ModPackKind::DeltaPatch,
        )
        .with_base_pack_id("pack.02_warn_textures")
        .with_audited_preset(SandboxQuotaPreset::Standard)
        .with_audit_tick(340)
        .with_usage(
            SandboxQuotaUsageInput::new()
                .with_total_bytes(6 * 1024 * 1024)
                .with_entry_count(80)
                .with_max_single_file_bytes(2 * 1024 * 1024)
                .with_max_path_depth(4)
                .with_patch_op_count(64),
        )
        .with_violation(SandboxViolationInput::new(
            "v.traversal_01",
            SandboxViolationCategory::PathTraversal,
            "../../engine/kernel.ron",
            "parent_dir_escape_detected",
        ))
        .with_violation(SandboxViolationInput::new(
            "v.reserved_01",
            SandboxViolationCategory::ReservedPath,
            "engine/core/manifest.lock",
            "reserved_namespace_write_blocked",
        ))
        .with_violation(SandboxViolationInput::new(
            "v.tampered_01",
            SandboxViolationCategory::DigestTampered,
            "assets/tables/weapons.ron",
            "blake3_payload_mismatch",
        )),
        // 5) 阻断级违规的普通资产包（超额条目数与超额单文件体积）
        ModSandboxPackAuditInput::new(
            "pack.05_blocked_quota",
            "mod.mega_overhaul",
            "3.0.0",
            ModPackKind::AssetPack,
        )
        .with_audited_preset(SandboxQuotaPreset::Standard)
        .with_audit_tick(410)
        .with_usage(
            SandboxQuotaUsageInput::new()
                .with_total_bytes(300 * 1024 * 1024)
                .with_entry_count(5_000)
                .with_max_single_file_bytes(40 * 1024 * 1024)
                .with_max_path_depth(14)
                .with_patch_op_count(0),
        ),
    ]
}

#[test]
fn clean_warning_and_blocked_verdicts_and_quota_bps_projection_are_exact() {
    assert_eq!(MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION, 1);
    assert_eq!(
        MOD_SANDBOX_REVIEW_STATE_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-sandbox-review-state.v1"
    );
    assert_eq!(
        MOD_SANDBOX_REVIEW_VIEW_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-sandbox-review-view.v1"
    );
    assert_eq!(
        MOD_SANDBOX_REVIEW_PACK_DIGEST_DOMAIN,
        "unbound-engine-ui.mod-sandbox-review-pack.v1"
    );
    assert_eq!(MOD_SANDBOX_REVIEW_QUOTA_FULL_BPS, 10_000);
    assert_eq!(MOD_SANDBOX_REVIEW_DEFAULT_WARN_THRESHOLD_BPS, 8_000);

    // 纯全绿场景
    let clean_only = vec![build_sandbox_review_fixture()[0].clone()];
    let clean_vm = ModSandboxReviewViewModel::from_packs(SandboxQuotaPreset::Standard, &clean_only)
        .expect("build clean model");
    let clean_view = clean_vm.project_view();
    assert_eq!(clean_view.summary.total_packs, 1);
    assert_eq!(clean_view.summary.passed_pack_count, 1);
    assert_eq!(clean_view.summary.warning_pack_count, 0);
    assert_eq!(clean_view.summary.blocked_pack_count, 0);
    assert_eq!(clean_view.summary.total_violations, 0);
    assert_eq!(
        clean_view.summary.overall_verdict,
        SandboxReviewVerdict::ApprovedClean
    );
    assert_eq!(clean_view.packs[0].badge, SandboxReviewBadge::Passed);
    assert_eq!(
        clean_view.packs[0].verdict,
        SandboxReviewVerdict::ApprovedClean
    );
    assert_eq!(clean_view.packs[0].quota_metrics.len(), 5);

    // 仅告警场景：未确认时为 PendingWarningConfirmation，确认放行后变为 ApprovedWithWarnings
    let warn_only = vec![build_sandbox_review_fixture()[1].clone()];
    let mut warn_vm =
        ModSandboxReviewViewModel::from_packs(SandboxQuotaPreset::Standard, &warn_only)
            .expect("build warn model");
    let before_confirm = warn_vm.project_view();
    assert_eq!(
        before_confirm.summary.overall_verdict,
        SandboxReviewVerdict::PendingWarningConfirmation
    );
    assert_eq!(before_confirm.packs[0].badge, SandboxReviewBadge::Warning);
    assert_eq!(
        before_confirm.packs[0].quota_metrics[0].metric,
        SandboxQuotaMetricKind::TotalBytes
    );
    assert_eq!(
        before_confirm.packs[0].quota_metrics[0].usage_bps,
        compute_quota_usage_bps(220 * 1024 * 1024, 256 * 1024 * 1024)
    );
    assert_eq!(
        before_confirm.packs[0].quota_metrics[0].badge,
        SandboxReviewBadge::Warning
    );

    let confirmed = warn_vm
        .dispatch(ModSandboxReviewAction::ConfirmWarningAllowance {
            pack_id: "pack.02_warn_textures".to_owned(),
        })
        .expect("confirm warning allowance");
    assert!(matches!(
        confirmed.intent,
        ModSandboxReviewIntent::AllowPackWithWarnings {
            ref pack_id,
            evaluated_preset: SandboxQuotaPreset::Standard,
            warning_count: 1,
            ..
        } if pack_id == "pack.02_warn_textures"
    ));
    assert_eq!(
        confirmed.view.summary.overall_verdict,
        SandboxReviewVerdict::ApprovedWithWarnings
    );
    assert_eq!(
        confirmed.view.packs[0].disposition,
        SandboxPackDisposition::WarningApproved
    );

    // 全量混合场景（全绿 + 告警 + 阻断）
    let full_vm = ModSandboxReviewViewModel::from_packs(
        SandboxQuotaPreset::Standard,
        &build_sandbox_review_fixture(),
    )
    .expect("build full model");
    let full_view = full_vm.project_view();
    assert_eq!(full_view.summary.total_packs, 5);
    assert_eq!(full_view.summary.passed_pack_count, 1);
    assert_eq!(full_view.summary.warning_pack_count, 2);
    assert_eq!(full_view.summary.blocked_pack_count, 2);
    assert_eq!(
        full_view.summary.overall_verdict,
        SandboxReviewVerdict::BlockedByViolations
    );
    assert_eq!(
        full_view
            .summary
            .counts_by_category
            .get(&SandboxViolationCategory::PathTraversal),
        Some(&1)
    );
    assert_eq!(
        full_view
            .summary
            .counts_by_category
            .get(&SandboxViolationCategory::ReservedPath),
        Some(&1)
    );
    assert_eq!(
        full_view
            .summary
            .counts_by_category
            .get(&SandboxViolationCategory::DigestTampered),
        Some(&1)
    );
    assert_eq!(
        full_view
            .summary
            .counts_by_category
            .get(&SandboxViolationCategory::QuotaTotalBytesExceeded),
        Some(&1)
    );
    assert_eq!(
        full_view
            .summary
            .counts_by_category
            .get(&SandboxViolationCategory::QuotaEntryCountExceeded),
        Some(&1)
    );
}

#[test]
fn multidimensional_filtering_sorting_and_preset_comparison_preview_work() {
    let mut vm = ModSandboxReviewViewModel::from_packs(
        SandboxQuotaPreset::Standard,
        &build_sandbox_review_fixture(),
    )
    .expect("build model");

    // 默认排序：徽章严重度降序 -> 最高配额占比降序 -> 包 ID 升序
    let default_order: Vec<String> = vm
        .project_view()
        .packs
        .into_iter()
        .map(|p| p.pack_id)
        .collect();
    assert_eq!(
        default_order,
        vec![
            "pack.05_blocked_quota",
            "pack.04_blocked_security",
            "pack.02_warn_textures",
            "pack.03_warn_delta",
            "pack.01_clean_assets",
        ]
    );

    // 切换排序为包 ID 升序
    vm.dispatch(ModSandboxReviewAction::SetSortOrder {
        sort_order: SandboxReviewSortOrder::PackIdAsc,
    })
    .expect("sort pack id asc");
    let id_order: Vec<String> = vm
        .project_view()
        .packs
        .into_iter()
        .map(|p| p.pack_id)
        .collect();
    assert_eq!(
        id_order,
        vec![
            "pack.01_clean_assets",
            "pack.02_warn_textures",
            "pack.03_warn_delta",
            "pack.04_blocked_security",
            "pack.05_blocked_quota",
        ]
    );

    // 切换排序为违规数量降序
    vm.dispatch(ModSandboxReviewAction::SetSortOrder {
        sort_order: SandboxReviewSortOrder::ViolationCountDescThenPackIdAsc,
    })
    .expect("sort violation count desc");
    let vcount_order: Vec<String> = vm
        .project_view()
        .packs
        .into_iter()
        .map(|p| p.pack_id)
        .collect();
    assert_eq!(vcount_order[0], "pack.05_blocked_quota");
    assert_eq!(vcount_order[1], "pack.04_blocked_security");

    // 多维过滤：仅增量补丁包 + 阻断级 + 路径穿越 + 关键词
    vm.dispatch(ModSandboxReviewAction::SetFilter {
        filter: ModSandboxReviewFilter::new()
            .with_pack_kind(ModPackKind::DeltaPatch)
            .with_severity(SandboxFindingSeverity::Blocking)
            .with_category(SandboxViolationCategory::PathTraversal)
            .with_keyword("KERNEL.RON"),
    })
    .expect("set multidimensional filter");
    let filtered = vm.project_view();
    assert_eq!(filtered.summary.total_packs, 5);
    assert_eq!(filtered.summary.visible_packs, 1);
    assert_eq!(filtered.packs[0].pack_id, "pack.04_blocked_security");
    assert_eq!(filtered.summary.visible_violations, 1);
    assert_eq!(
        filtered.visible_violations[0].violation_id,
        "v.traversal_01"
    );

    // 清空过滤，测试预设档位对比预览：切至 Strict 时 pack.02_warn_textures 和 pack.03_warn_delta 均超额变阻断
    vm.dispatch(ModSandboxReviewAction::SetFilter {
        filter: ModSandboxReviewFilter::new(),
    })
    .expect("clear filter");
    let strict_preview = vm
        .dispatch(ModSandboxReviewAction::SetComparisonPreset {
            preset: Some(SandboxQuotaPreset::Strict),
        })
        .expect("preview strict preset");
    assert_eq!(
        strict_preview.view.comparison_preset,
        Some(SandboxQuotaPreset::Strict)
    );
    let warn_tex_strict = strict_preview
        .view
        .packs
        .iter()
        .find(|p| p.pack_id == "pack.02_warn_textures")
        .expect("pack.02 exists");
    assert_eq!(warn_tex_strict.evaluated_preset, SandboxQuotaPreset::Strict);
    assert_eq!(warn_tex_strict.badge, SandboxReviewBadge::Blocked);

    // 切换对比预览至 Expanded：pack.02_warn_textures 与 pack.05_blocked_quota 均降为全绿通过
    let expanded_preview = vm
        .dispatch(ModSandboxReviewAction::SetComparisonPreset {
            preset: Some(SandboxQuotaPreset::Expanded),
        })
        .expect("preview expanded preset");
    let mega_expanded = expanded_preview
        .view
        .packs
        .iter()
        .find(|p| p.pack_id == "pack.05_blocked_quota")
        .expect("pack.05 exists");
    assert_eq!(mega_expanded.evaluated_preset, SandboxQuotaPreset::Expanded);
    assert_eq!(mega_expanded.badge, SandboxReviewBadge::Passed);
    assert_eq!(mega_expanded.blocking_count, 0);

    // 关闭对比预览恢复 Standard
    let restored = vm
        .dispatch(ModSandboxReviewAction::SetComparisonPreset { preset: None })
        .expect("clear comparison preset");
    assert_eq!(restored.view.comparison_preset, None);
    assert_eq!(restored.view.summary.blocked_pack_count, 2);
}

#[test]
fn state_transitions_blocking_gate_and_quarantine_rollback_intents_work() {
    let mut vm = ModSandboxReviewViewModel::from_packs(
        SandboxQuotaPreset::Standard,
        &build_sandbox_review_fixture(),
    )
    .expect("build model");

    // 纯值 with_action 不修改原实例，且与可变 dispatch 产出的状态指纹一致
    let (pure_next, pure_outcome) = vm
        .with_action(ModSandboxReviewAction::SelectViolation {
            pack_id: "pack.04_blocked_security".to_owned(),
            violation_id: "v.tampered_01".to_owned(),
        })
        .expect("pure select violation");
    assert_eq!(vm.selected_pack_id(), None);
    assert_eq!(vm.selected_violation_id(), None);
    assert_eq!(
        pure_next.selected_pack_id(),
        Some("pack.04_blocked_security")
    );
    assert_eq!(pure_next.selected_violation_id(), Some("v.tampered_01"));
    assert!(
        pure_outcome
            .view
            .visible_violations
            .iter()
            .any(|v| v.violation_id == "v.tampered_01" && v.is_selected)
    );

    let mut_outcome = vm
        .dispatch(ModSandboxReviewAction::SelectViolation {
            pack_id: "pack.04_blocked_security".to_owned(),
            violation_id: "v.tampered_01".to_owned(),
        })
        .expect("mut select violation");
    assert_eq!(vm.state_digest_blake3(), pure_next.state_digest_blake3());
    assert_eq!(mut_outcome.view, pure_outcome.view);

    // 阻断项强制拦截放行确认
    let blocked_err = vm
        .dispatch(ModSandboxReviewAction::ConfirmWarningAllowance {
            pack_id: "pack.04_blocked_security".to_owned(),
        })
        .expect_err("blocking pack cannot be allowed");
    assert!(matches!(
        blocked_err,
        ModSandboxReviewError::BlockingViolationsPreventAllowance {
            ref pack_id,
            blocking_count: 3,
            evaluated_preset: SandboxQuotaPreset::Standard,
        } if pack_id == "pack.04_blocked_security"
    ));

    // 全绿包无需确认仅告警放行
    let clean_err = vm
        .dispatch(ModSandboxReviewAction::ConfirmWarningAllowance {
            pack_id: "pack.01_clean_assets".to_owned(),
        })
        .expect_err("clean pack has no warnings to confirm");
    assert!(matches!(
        clean_err,
        ModSandboxReviewError::NoWarningsToConfirm { ref pack_id } if pack_id == "pack.01_clean_assets"
    ));

    // 空隔离原因码被拒绝
    assert!(matches!(
        vm.dispatch(ModSandboxReviewAction::RequestQuarantinePack {
            pack_id: "pack.04_blocked_security".to_owned(),
            reason_code: "   ".to_owned(),
        }),
        Err(ModSandboxReviewError::EmptyReasonCode { .. })
    ));

    // 触发隔离意图
    let quarantine_out = vm
        .dispatch(ModSandboxReviewAction::RequestQuarantinePack {
            pack_id: "pack.04_blocked_security".to_owned(),
            reason_code: "E_SANDBOX_TAMPER_QUARANTINE".to_owned(),
        })
        .expect("request quarantine");
    assert!(matches!(
        quarantine_out.intent,
        ModSandboxReviewIntent::QuarantinePack {
            ref pack_id,
            ref reason_code,
            ..
        } if pack_id == "pack.04_blocked_security" && reason_code == "E_SANDBOX_TAMPER_QUARANTINE"
    ));
    assert_eq!(quarantine_out.view.summary.quarantined_pack_count, 1);

    // 触发回滚意图
    let rollback_out = vm
        .dispatch(ModSandboxReviewAction::RequestRollbackPack {
            pack_id: "pack.05_blocked_quota".to_owned(),
            target_version: Some("2.9.0".to_owned()),
        })
        .expect("request rollback");
    assert!(matches!(
        rollback_out.intent,
        ModSandboxReviewIntent::RollbackPack {
            ref pack_id,
            ref target_version,
            ..
        } if pack_id == "pack.05_blocked_quota" && target_version.as_deref() == Some("2.9.0")
    ));
    assert_eq!(rollback_out.view.summary.rollback_requested_pack_count, 1);

    // 意图队列可完整消费
    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 2);
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn cross_input_order_determinism_holds_byte_for_byte() {
    let forward = build_sandbox_review_fixture();
    let mut reversed = forward.clone();
    reversed.reverse();
    for item in &mut reversed {
        item.violations.reverse();
    }

    let vm_a =
        ModSandboxReviewViewModel::from_packs(SandboxQuotaPreset::Standard, &forward).expect("a");
    let vm_b =
        ModSandboxReviewViewModel::from_packs(SandboxQuotaPreset::Standard, &reversed).expect("b");

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(vm_a.state_digest_hex(), vm_b.state_digest_hex());

    let mut hex_buf = String::from("DIRTY_HEX");
    vm_a.state_digest_hex_into(&mut hex_buf);
    assert_eq!(hex_buf, vm_a.state_digest_hex());

    let view_a = vm_a.project_view();
    let view_b = vm_b.project_view();
    assert_eq!(view_a, view_b);
    assert_eq!(view_a.digest_blake3, view_b.digest_blake3);
    assert_eq!(view_a.to_json(), view_b.to_json());
    assert_eq!(view_a.to_ron(), view_b.to_ron());
}

#[test]
fn ron_json_roundtrip_buffer_reuse_and_tamper_checks_are_strict() {
    let mut vm = ModSandboxReviewViewModel::from_packs(
        SandboxQuotaPreset::Standard,
        &build_sandbox_review_fixture(),
    )
    .expect("build model");
    vm.dispatch(ModSandboxReviewAction::SelectViolation {
        pack_id: "pack.04_blocked_security".to_owned(),
        violation_id: "v.traversal_01".to_owned(),
    })
    .expect("select violation");
    vm.dispatch(ModSandboxReviewAction::ConfirmWarningAllowance {
        pack_id: "pack.02_warn_textures".to_owned(),
    })
    .expect("confirm warning");
    let view = vm.project_view();
    assert!(view.verify_digest());

    // digest_hex_into 复用缓冲区一致性
    let mut digest_buf = String::from("STALE_DIGEST");
    view.digest_hex_into(&mut digest_buf);
    assert_eq!(digest_buf, view.digest_hex());

    // JSON 往返与 *_into 逐字节一致
    let json = format_mod_sandbox_review_view_json(&view);
    let mut json_buf = String::from("STALE_JSON_BUFFER");
    format_mod_sandbox_review_view_json_into(&view, &mut json_buf);
    assert_eq!(json, json_buf);
    view.to_json_into(&mut json_buf);
    assert_eq!(json, json_buf);
    assert!(!json.contains('\r'));
    assert!(json.ends_with('\n'));
    let parsed_json =
        parse_mod_sandbox_review_view_json_strict(&json).expect("strict json roundtrip");
    assert_eq!(parsed_json, view);

    // RON 往返与 *_into 逐字节一致
    let ron = format_mod_sandbox_review_view_ron(&view);
    let mut ron_buf = String::from("STALE_RON_BUFFER");
    format_mod_sandbox_review_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    view.to_ron_into(&mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(!ron.contains('\r'));
    assert!(ron.ends_with('\n'));
    let parsed_ron = parse_mod_sandbox_review_view_ron_strict(&ron).expect("strict ron roundtrip");
    assert_eq!(parsed_ron, view);

    // 1) schema_version 不匹配
    let bad_ver_json = json.replacen("\"schema_version\": 1,", "\"schema_version\": 42,", 1);
    assert_eq!(
        parse_mod_sandbox_review_view_json_strict(&bad_ver_json),
        Err(ModSandboxReviewCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 42,
        })
    );
    let bad_ver_ron = ron.replacen("schema_version: 1,", "schema_version: 42,", 1);
    assert_eq!(
        parse_mod_sandbox_review_view_ron_strict(&bad_ver_ron),
        Err(ModSandboxReviewCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 42,
        })
    );

    // 2) 未知字段拒绝
    let unknown_json = json.replacen(
        "\"view_revision\": 2,",
        "\"view_revision\": 2,\n  \"rogue_field\": true,",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_review_view_json_strict(&unknown_json),
        Err(ModSandboxReviewCodecError::UnknownField { field, .. }) if field == "rogue_field"
    ));
    let unknown_ron = ron.replacen(
        "view_revision: 2,",
        "view_revision: 2,\n    rogue_field: true,",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_review_view_ron_strict(&unknown_ron),
        Err(ModSandboxReviewCodecError::UnknownField { field, .. }) if field == "rogue_field"
    ));

    // 3) 重复字段拒绝
    let dup_json = json.replacen(
        "\"view_revision\": 2,",
        "\"view_revision\": 2,\n  \"view_revision\": 2,",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_review_view_json_strict(&dup_json),
        Err(ModSandboxReviewCodecError::DuplicateField { field, .. }) if field == "view_revision"
    ));
    let dup_ron = ron.replacen(
        "view_revision: 2,",
        "view_revision: 2,\n    view_revision: 2,",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_review_view_ron_strict(&dup_ron),
        Err(ModSandboxReviewCodecError::DuplicateField { field, .. }) if field == "view_revision"
    ));

    // 4) 缺漏字段拒绝
    let missing_json = json.replacen("  \"active_preset\": \"standard\",\n", "", 1);
    assert!(matches!(
        parse_mod_sandbox_review_view_json_strict(&missing_json),
        Err(ModSandboxReviewCodecError::MissingField {
            field: "active_preset",
            ..
        })
    ));
    let missing_ron = ron.replacen("    active_preset: \"standard\",\n", "", 1);
    assert!(matches!(
        parse_mod_sandbox_review_view_ron_strict(&missing_ron),
        Err(ModSandboxReviewCodecError::MissingField {
            field: "active_preset",
            ..
        })
    ));

    // 5) 视图摘要篡改拒绝
    let tampered_view_json = json.replacen(
        &view.digest_hex(),
        "0000000000000000000000000000000000000000000000000000000000000000",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_review_view_json_strict(&tampered_view_json),
        Err(ModSandboxReviewCodecError::DigestMismatch {
            context: "ModSandboxReviewView",
            ..
        })
    ));

    // 6) 单包摘要篡改拒绝
    let pack_digest = view.packs[0].pack_digest_hex();
    let tampered_pack_ron = ron.replacen(
        &pack_digest,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_review_view_ron_strict(&tampered_pack_ron),
        Err(ModSandboxReviewCodecError::DigestMismatch {
            context: "ModSandboxPackReviewView",
            ..
        })
    ));
}
