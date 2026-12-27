use unbound_engine_ui::{
    I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN, I18N_VARIANT_HISTORY_SNAPSHOT_DIGEST_DOMAIN,
    I18N_VARIANT_HISTORY_STATE_DIGEST_DOMAIN, I18N_VARIANT_HISTORY_VIEW_DIGEST_DOMAIN,
    I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION, I18nVariantHistoryAction,
    I18nVariantHistoryCodecError, I18nVariantHistoryError, I18nVariantHistoryFilter,
    I18nVariantHistoryIntent, I18nVariantHistoryViewModel, I18nVariantSnapshotInput,
    VariantAssetEntryInput, VariantAssetKind, VariantDiffChangeKind, VariantHistoryOverallVerdict,
    VariantHistorySortOrder, VariantIntegrityStatus, VariantQuarantineRecordInput,
    VariantRollbackRisk, VariantSnapshotDisposition, format_i18n_variant_history_view_json,
    format_i18n_variant_history_view_json_into, format_i18n_variant_history_view_ron,
    format_i18n_variant_history_view_ron_into, parse_i18n_variant_history_view_json_strict,
    parse_i18n_variant_history_view_ron_strict,
};

fn build_mixed_snapshots() -> Vec<I18nVariantSnapshotInput> {
    let snap_v1 =
        I18nVariantSnapshotInput::new("snap-001", "1.0.0", 1, VariantIntegrityStatus::Verified)
            .with_recorded_tick(1_000)
            .with_manifest_checksum_hex(
                "1111111111111111111111111111111111111111111111111111111111111111",
            )
            .with_label("初始稳定版")
            .with_variants([
                VariantAssetEntryInput::new(
                    "ui/title_banner",
                    "en_us",
                    VariantAssetKind::TextureAtlas,
                    "assets/en-US/title_banner.ktx2",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    1024,
                ),
                VariantAssetEntryInput::new(
                    "vo/intro_line_01",
                    "zh_cn",
                    VariantAssetKind::AudioVoiceover,
                    "assets/zh-CN/intro_01_v1.ogg",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    4096,
                )
                .with_fallback_locale("en_us"),
                VariantAssetEntryInput::new(
                    "sub/intro_01",
                    "ja_jp",
                    VariantAssetKind::SubtitleTrack,
                    "assets/ja-JP/intro_01.vtt",
                    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    512,
                ),
            ]);

    let snap_v2_active =
        I18nVariantSnapshotInput::new("snap-002", "1.1.0", 2, VariantIntegrityStatus::Verified)
            .with_recorded_tick(2_000)
            .with_active(true)
            .with_manifest_checksum_hex(
                "2222222222222222222222222222222222222222222222222222222222222222",
            )
            .with_label("当前活跃发布版")
            .with_variants([
                VariantAssetEntryInput::new(
                    "ui/title_banner",
                    "en-US",
                    VariantAssetKind::TextureAtlas,
                    "assets/en-US/title_banner.ktx2",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    1024,
                ),
                VariantAssetEntryInput::new(
                    "vo/intro_line_01",
                    "zh-CN",
                    VariantAssetKind::AudioVoiceover,
                    "assets/zh-CN/intro_01_v2.ogg",
                    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    4608,
                )
                .with_fallback_locale("en-US"),
                VariantAssetEntryInput::new(
                    "font/main_cjk",
                    "zh-CN",
                    VariantAssetKind::FontBundle,
                    "assets/zh-CN/main_cjk.ttf",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    8192,
                ),
                VariantAssetEntryInput::new(
                    "layout/hud_rtl",
                    "ar-SA",
                    VariantAssetKind::UiLayoutOverride,
                    "assets/ar-SA/hud_rtl.ron",
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    768,
                ),
            ]);

    let snap_v3_warning = I18nVariantSnapshotInput::new(
        "snap-003-warn",
        "1.1.1-rc1",
        3,
        VariantIntegrityStatus::Warning,
    )
    .with_recorded_tick(3_000)
    .with_manifest_checksum_hex("3333333333333333333333333333333333333333333333333333333333333333")
    .with_label("候选告警版")
    .with_variants([
        VariantAssetEntryInput::new(
            "ui/title_banner",
            "en-US",
            VariantAssetKind::TextureAtlas,
            "assets/en-US/title_banner.ktx2",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            1024,
        ),
        VariantAssetEntryInput::new(
            "vo/intro_line_01",
            "zh-CN",
            VariantAssetKind::AudioVoiceover,
            "assets/zh-CN/intro_01_v2.ogg",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            4608,
        ),
        VariantAssetEntryInput::new(
            "font/main_cjk",
            "zh-CN",
            VariantAssetKind::FontBundle,
            "assets/zh-CN/main_cjk.ttf",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            8192,
        ),
        VariantAssetEntryInput::new(
            "layout/hud_rtl",
            "ar-SA",
            VariantAssetKind::UiLayoutOverride,
            "assets/ar-SA/hud_rtl.ron",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            768,
        ),
    ])
    .with_quarantine_record(
        VariantQuarantineRecordInput::new(
            "qr-warn-01",
            "W_FALLBACK_FONT_METRICS",
            "ar-SA 字体回退度量存在轻微偏差",
            3_005,
        )
        .with_affected_locales(["ar_sa"]),
    );

    let snap_v4_tampered = I18nVariantSnapshotInput::new(
        "snap-004-tampered",
        "1.2.0-bad",
        4,
        VariantIntegrityStatus::Tampered,
    )
    .with_recorded_tick(4_000)
    .with_manifest_checksum_hex("4444444444444444444444444444444444444444444444444444444444444444")
    .with_label("签名被篡改快照")
    .with_variants([VariantAssetEntryInput::new(
        "ui/title_banner",
        "en-US",
        VariantAssetKind::TextureAtlas,
        "assets/en-US/title_banner_bad.ktx2",
        "9999999999999999999999999999999999999999999999999999999999999999",
        2048,
    )])
    .with_quarantine_record(
        VariantQuarantineRecordInput::new(
            "qr-tamper-01",
            "E_MANIFEST_DIGEST_MISMATCH",
            "清单 BLAKE3 摘要与磁盘载荷不匹配",
            4_010,
        )
        .with_affected_locales(["en-US", "zh-CN"]),
    );

    let snap_v5_incomplete = I18nVariantSnapshotInput::new(
        "snap-005-incomplete",
        "1.2.1-part",
        5,
        VariantIntegrityStatus::Incomplete,
    )
    .with_recorded_tick(5_000)
    .with_manifest_checksum_hex("5555555555555555555555555555555555555555555555555555555555555555")
    .with_label("缺失资源分片快照")
    .with_quarantine_record(
        VariantQuarantineRecordInput::new(
            "qr-inc-01",
            "E_MISSING_LOCALE_CHUNK",
            "ja-JP 语音分片缺失",
            5_020,
        )
        .with_affected_locales(["ja_jp"]),
    );

    vec![
        snap_v1,
        snap_v2_active,
        snap_v3_warning,
        snap_v4_tampered,
        snap_v5_incomplete,
    ]
}

#[test]
fn i18n_variant_history_healthy_warning_and_quarantine_verdicts() {
    assert_eq!(I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION, 1);
    assert!(!I18N_VARIANT_HISTORY_STATE_DIGEST_DOMAIN.is_empty());
    assert!(!I18N_VARIANT_HISTORY_VIEW_DIGEST_DOMAIN.is_empty());
    assert!(!I18N_VARIANT_HISTORY_SNAPSHOT_DIGEST_DOMAIN.is_empty());
    assert!(!I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN.is_empty());

    // 1. 纯健康快照集合 -> Healthy
    let healthy_snaps = vec![
        I18nVariantSnapshotInput::new("h-1", "1.0.0", 1, VariantIntegrityStatus::Verified)
            .with_active(true)
            .with_variant(VariantAssetEntryInput::new(
                "ui/ok",
                "en-US",
                VariantAssetKind::TextureAtlas,
                "assets/en-US/ok.ktx2",
                "aaaa",
                128,
            )),
    ];
    let healthy_vm = I18nVariantHistoryViewModel::from_snapshots(&healthy_snaps)
        .expect("healthy snapshots should build");
    let healthy_view = healthy_vm.project_view();
    assert_eq!(
        healthy_view.summary.overall_verdict,
        VariantHistoryOverallVerdict::Healthy
    );
    assert_eq!(healthy_view.active_snapshot_id.as_deref(), Some("h-1"));
    assert!(healthy_view.verify_digest());

    // 2. 仅含警告快照 -> WarningOnly
    let warn_snaps = vec![
        I18nVariantSnapshotInput::new("w-1", "1.0.0", 1, VariantIntegrityStatus::Verified)
            .with_active(true),
        I18nVariantSnapshotInput::new("w-2", "1.0.1", 2, VariantIntegrityStatus::Warning),
    ];
    let warn_vm = I18nVariantHistoryViewModel::from_snapshots(&warn_snaps)
        .expect("warning snapshots should build");
    let warn_view = warn_vm.project_view();
    assert_eq!(
        warn_view.summary.overall_verdict,
        VariantHistoryOverallVerdict::WarningOnly
    );

    // 3. 混合损坏/篡改/不完整场景 -> QuarantineAttentionRequired
    let vm = I18nVariantHistoryViewModel::from_snapshots(&build_mixed_snapshots())
        .expect("mixed snapshots should build");
    assert_eq!(vm.len(), 5);
    assert!(!vm.is_empty());
    assert_eq!(vm.active_snapshot_id(), Some("snap-002"));
    assert_eq!(vm.baseline_snapshot_id(), Some("snap-002"));

    let view = vm.project_view();
    assert_eq!(
        view.summary.overall_verdict,
        VariantHistoryOverallVerdict::QuarantineAttentionRequired
    );
    assert_eq!(view.summary.total_snapshots, 5);
    assert_eq!(view.summary.visible_snapshots, 5);
    assert_eq!(view.summary.verified_snapshot_count, 2);
    assert_eq!(view.summary.warning_snapshot_count, 1);
    assert_eq!(view.summary.corrupted_snapshot_count, 2);
    assert_eq!(view.summary.total_quarantine_records, 3);
    assert!(view.verify_digest());

    // 校验各快照的风险分级与回滚许可
    let by_id = |id: &str| {
        view.snapshots
            .iter()
            .find(|s| s.snapshot_id == id)
            .expect("snapshot exists")
    };
    let s1 = by_id("snap-001");
    assert_eq!(s1.rollback_risk, VariantRollbackRisk::High);
    assert!(s1.rollback_allowed);
    assert_eq!(s1.locales, vec!["en-US", "ja-JP", "zh-CN"]);

    let s2 = by_id("snap-002");
    assert!(s2.is_active);
    assert!(!s2.rollback_allowed);
    assert_eq!(s2.rollback_risk, VariantRollbackRisk::Low);

    let s3 = by_id("snap-003-warn");
    assert_eq!(s3.rollback_risk, VariantRollbackRisk::Medium);
    assert!(s3.rollback_allowed);

    let s4 = by_id("snap-004-tampered");
    assert_eq!(s4.rollback_risk, VariantRollbackRisk::Blocked);
    assert!(!s4.rollback_allowed);

    let s5 = by_id("snap-005-incomplete");
    assert_eq!(s5.rollback_risk, VariantRollbackRisk::Blocked);
    assert!(!s5.rollback_allowed);
}

#[test]
fn i18n_variant_history_two_version_diff_and_baseline_switching() {
    let mut vm = I18nVariantHistoryViewModel::from_snapshots(&build_mixed_snapshots())
        .expect("mixed snapshots should build");

    // 选中 snap-001，以默认活跃基线 snap-002 对比
    let outcome = vm
        .dispatch(I18nVariantHistoryAction::SelectSnapshot {
            snapshot_id: "snap-001".to_string(),
        })
        .expect("select snap-001");
    assert_eq!(
        outcome.intent,
        I18nVariantHistoryIntent::SnapshotSelected {
            previous_snapshot_id: None,
            current_snapshot_id: Some("snap-001".to_string()),
        }
    );

    let diff = outcome
        .view
        .version_diff
        .as_ref()
        .expect("diff between snap-002 and snap-001 should exist");
    assert_eq!(diff.baseline_snapshot_id, "snap-002");
    assert_eq!(diff.target_snapshot_id, "snap-001");
    // snap-001 相对 snap-002：新增 sub/intro_01 (ja-JP)，删除 font/main_cjk (zh-CN) 与 layout/hud_rtl (ar-SA)，修改 vo/intro_line_01 (zh-CN)
    assert_eq!(diff.added_count, 1);
    assert_eq!(diff.removed_count, 2);
    assert_eq!(diff.modified_count, 1);
    assert_eq!(diff.affected_locales, vec!["ar-SA", "ja-JP", "zh-CN"]);
    assert_eq!(diff.entries.len(), 4);
    assert_eq!(diff.diff_digest_blake3, diff.compute_diff_digest_blake3());
    assert_eq!(diff.diff_digest_hex().len(), 64);

    let modified = diff
        .entries
        .iter()
        .find(|e| e.asset_key == "vo/intro_line_01" && e.locale_tag == "zh-CN")
        .expect("modified voiceover entry");
    assert_eq!(modified.change_kind, VariantDiffChangeKind::Modified);
    assert_eq!(
        modified.baseline_path.as_deref(),
        Some("assets/zh-CN/intro_01_v2.ogg")
    );
    assert_eq!(
        modified.target_path.as_deref(),
        Some("assets/zh-CN/intro_01_v1.ogg")
    );
    assert_eq!(modified.baseline_bytes, Some(4608));
    assert_eq!(modified.target_bytes, Some(4096));

    // 清空基线后 version_diff 为 None
    let cleared = vm
        .dispatch(I18nVariantHistoryAction::SetComparisonBaseline { snapshot_id: None })
        .expect("clear baseline");
    assert!(cleared.view.version_diff.is_none());

    // 将基线切换为 snap-001 后与 snap-001 自身对比，差异应为空列表
    let self_diff = vm
        .dispatch(I18nVariantHistoryAction::SetComparisonBaseline {
            snapshot_id: Some("snap-001".to_string()),
        })
        .expect("set baseline to snap-001");
    let same = self_diff
        .view
        .version_diff
        .as_ref()
        .expect("self diff exists");
    assert_eq!(same.added_count, 0);
    assert_eq!(same.removed_count, 0);
    assert_eq!(same.modified_count, 0);
    assert!(same.entries.is_empty());
}

#[test]
fn i18n_variant_history_filtering_and_stable_sorting() {
    let mut vm = I18nVariantHistoryViewModel::from_snapshots(&build_mixed_snapshots())
        .expect("mixed snapshots should build");

    // 1. 按语言标签（非规范写法 zh_cn 自动规范化为 zh-CN）过滤
    let by_locale = vm
        .dispatch(I18nVariantHistoryAction::SetFilter {
            filter: I18nVariantHistoryFilter::new().with_locale_tag("zh_cn"),
        })
        .expect("filter by zh_cn");
    assert_eq!(by_locale.view.filter.locale_tag.as_deref(), Some("zh-CN"));
    let ids: Vec<&str> = by_locale
        .view
        .snapshots
        .iter()
        .map(|s| s.snapshot_id.as_str())
        .collect();
    // snap-004-tampered（隔离记录影响 zh-CN）、snap-003-warn、snap-002、snap-001 含 zh-CN（默认按 RevisionDescThenIdAsc 降序）
    assert_eq!(
        ids,
        vec!["snap-004-tampered", "snap-003-warn", "snap-002", "snap-001"]
    );

    // 2. 组合状态 + 风险 + 关键词过滤
    let combined = vm
        .dispatch(I18nVariantHistoryAction::SetFilter {
            filter: I18nVariantHistoryFilter::new()
                .with_integrity_status(VariantIntegrityStatus::Warning)
                .with_rollback_risk(VariantRollbackRisk::Medium)
                .with_keyword("候选"),
        })
        .expect("combined filter");
    assert_eq!(combined.view.snapshots.len(), 1);
    assert_eq!(combined.view.snapshots[0].snapshot_id, "snap-003-warn");

    // 清空过滤器后测试全部 4 种稳定排序
    vm.dispatch(I18nVariantHistoryAction::SetFilter {
        filter: I18nVariantHistoryFilter::new(),
    })
    .expect("reset filter");

    let s_id_asc = vm
        .dispatch(I18nVariantHistoryAction::SetSortOrder {
            sort_order: VariantHistorySortOrder::SnapshotIdAsc,
        })
        .expect("sort by id asc");
    assert_eq!(
        s_id_asc
            .view
            .snapshots
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "snap-001",
            "snap-002",
            "snap-003-warn",
            "snap-004-tampered",
            "snap-005-incomplete",
        ]
    );

    let s_risk_desc = vm
        .dispatch(I18nVariantHistoryAction::SetSortOrder {
            sort_order: VariantHistorySortOrder::RiskDescThenRevisionDesc,
        })
        .expect("sort by risk desc");
    assert_eq!(
        s_risk_desc
            .view
            .snapshots
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "snap-005-incomplete",
            "snap-004-tampered",
            "snap-001",
            "snap-003-warn",
            "snap-002",
        ]
    );

    let s_var_desc = vm
        .dispatch(I18nVariantHistoryAction::SetSortOrder {
            sort_order: VariantHistorySortOrder::VariantCountDescThenIdAsc,
        })
        .expect("sort by variant count desc");
    assert_eq!(
        s_var_desc
            .view
            .snapshots
            .iter()
            .map(|s| s.snapshot_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "snap-002",
            "snap-003-warn",
            "snap-001",
            "snap-004-tampered",
            "snap-005-incomplete",
        ]
    );
}

#[test]
fn i18n_variant_history_state_transitions_rollback_blocking_and_with_action_parity() {
    let mut vm = I18nVariantHistoryViewModel::from_snapshots(&build_mixed_snapshots())
        .expect("mixed snapshots should build");

    // 1. 纯值 with_action 与可变 dispatch 状态摘要完全一致
    let select_action = I18nVariantHistoryAction::SelectSnapshot {
        snapshot_id: "snap-001".to_string(),
    };
    let (pure_next, pure_outcome) = vm
        .with_action(select_action.clone())
        .expect("with_action should succeed");
    let mut_outcome = vm.dispatch(select_action).expect("dispatch should succeed");
    assert_eq!(pure_next.state_digest_blake3(), vm.state_digest_blake3());
    assert_eq!(pure_outcome, mut_outcome);

    // 2. 强制拦截篡改/不完整/当前活跃快照的回滚
    let err_tampered = vm
        .dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
            target_snapshot_id: "snap-004-tampered".to_string(),
        })
        .expect_err("tampered snapshot rollback must be blocked");
    assert!(matches!(
        err_tampered,
        I18nVariantHistoryError::RollbackBlockedForUnsafeSnapshot {
            integrity_status: VariantIntegrityStatus::Tampered,
            ..
        }
    ));

    let err_incomplete = vm
        .dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
            target_snapshot_id: "snap-005-incomplete".to_string(),
        })
        .expect_err("incomplete snapshot rollback must be blocked");
    assert!(matches!(
        err_incomplete,
        I18nVariantHistoryError::RollbackBlockedForUnsafeSnapshot {
            integrity_status: VariantIntegrityStatus::Incomplete,
            ..
        }
    ));

    let err_active = vm
        .dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
            target_snapshot_id: "snap-002".to_string(),
        })
        .expect_err("active snapshot rollback must be blocked");
    assert!(matches!(
        err_active,
        I18nVariantHistoryError::RollbackBlockedForActiveSnapshot { .. }
    ));

    // 3. 对篡改快照触发隔离屏蔽意图，并验证空原因码拦截
    let err_empty_reason = vm
        .dispatch(I18nVariantHistoryAction::RequestQuarantineShield {
            snapshot_id: "snap-004-tampered".to_string(),
            reason_code: "   ".to_string(),
        })
        .expect_err("empty reason code must fail");
    assert!(matches!(
        err_empty_reason,
        I18nVariantHistoryError::EmptyReasonCode { .. }
    ));

    let shielded = vm
        .dispatch(I18nVariantHistoryAction::RequestQuarantineShield {
            snapshot_id: "snap-004-tampered".to_string(),
            reason_code: "OPS_SHIELD_TAMPERED".to_string(),
        })
        .expect("shield tampered snapshot");
    assert!(matches!(
        shielded.intent,
        I18nVariantHistoryIntent::QuarantineSnapshotShielded { ref snapshot_id, .. }
            if snapshot_id == "snap-004-tampered"
    ));
    let shielded_snap = shielded
        .view
        .snapshots
        .iter()
        .find(|s| s.snapshot_id == "snap-004-tampered")
        .expect("tampered snap");
    assert_eq!(
        shielded_snap.disposition,
        VariantSnapshotDisposition::QuarantineShielded
    );
    assert!(
        shielded_snap
            .quarantine_records
            .iter()
            .all(|r| r.is_shielded)
    );

    // 4. 隔离屏蔽一个原本安全的快照后，同样禁止回滚与降级恢复
    vm.dispatch(I18nVariantHistoryAction::RequestQuarantineShield {
        snapshot_id: "snap-003-warn".to_string(),
        reason_code: "OPS_HOLD_CANDIDATE".to_string(),
    })
    .expect("shield warning snapshot");
    let err_shielded_rb = vm
        .dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
            target_snapshot_id: "snap-003-warn".to_string(),
        })
        .expect_err("shielded snapshot rollback must be blocked");
    assert!(matches!(
        err_shielded_rb,
        I18nVariantHistoryError::RollbackBlockedForUnsafeSnapshot {
            disposition: VariantSnapshotDisposition::QuarantineShielded,
            ..
        }
    ));
    let err_shielded_deg = vm
        .dispatch(I18nVariantHistoryAction::RequestDegradedRecovery {
            fallback_snapshot_id: "snap-003-warn".to_string(),
            reason_code: "FALLBACK_TEST".to_string(),
        })
        .expect_err("shielded fallback must be blocked");
    assert!(matches!(
        err_shielded_deg,
        I18nVariantHistoryError::DegradedRecoveryBlockedForUnsafeFallback { .. }
    ));

    // 5. 对安全历史快照执行回滚预检与降级恢复意图触发
    let rb = vm
        .dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
            target_snapshot_id: "snap-001".to_string(),
        })
        .expect("safe rollback precheck should succeed");
    assert!(matches!(
        rb.intent,
        I18nVariantHistoryIntent::SafeRollbackPrechecked {
            ref target_snapshot_id,
            rollback_risk: VariantRollbackRisk::High,
            ..
        } if target_snapshot_id == "snap-001"
    ));
    assert_eq!(rb.view.summary.rollback_prechecked_count, 1);

    let deg = vm
        .dispatch(I18nVariantHistoryAction::RequestDegradedRecovery {
            fallback_snapshot_id: "snap-001".to_string(),
            reason_code: "FALLBACK_SAFE_BASELINE".to_string(),
        })
        .expect("degraded recovery to safe snapshot should succeed");
    assert!(matches!(
        deg.intent,
        I18nVariantHistoryIntent::DegradedRecoveryRequested {
            ref fallback_snapshot_id,
            ..
        } if fallback_snapshot_id == "snap-001"
    ));
    assert_eq!(deg.view.summary.degraded_recovery_count, 1);

    // 清空选区并消费待处理意图队列
    vm.dispatch(I18nVariantHistoryAction::ClearSnapshotSelection)
        .expect("clear selection");
    assert!(vm.selected_snapshot_id().is_none());
    assert!(!vm.pending_intents().is_empty());
    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 4);
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn i18n_variant_history_cross_input_order_determinism() {
    let forward = build_mixed_snapshots();
    let mut reversed = build_mixed_snapshots();
    reversed.reverse();
    for snap in &mut reversed {
        snap.variants.reverse();
        snap.quarantine_records.reverse();
        for rec in &mut snap.quarantine_records {
            rec.affected_locales.reverse();
        }
    }

    let mut vm_a = I18nVariantHistoryViewModel::from_snapshots(&forward).expect("vm_a");
    let mut vm_b = I18nVariantHistoryViewModel::from_snapshots(&reversed).expect("vm_b");

    vm_a.dispatch(I18nVariantHistoryAction::SelectSnapshot {
        snapshot_id: "snap-001".to_string(),
    })
    .expect("select a");
    vm_b.dispatch(I18nVariantHistoryAction::SelectSnapshot {
        snapshot_id: "snap-001".to_string(),
    })
    .expect("select b");

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(vm_a.state_digest_hex(), vm_b.state_digest_hex());

    let view_a = vm_a.project_view();
    let view_b = vm_b.project_view();
    assert_eq!(view_a, view_b);
    assert_eq!(view_a.digest_blake3, view_b.digest_blake3);
    assert_eq!(view_a.to_json(), view_b.to_json());
    assert_eq!(view_a.to_ron(), view_b.to_ron());
}

#[test]
fn i18n_variant_history_strict_ron_json_roundtrip_into_and_tamper_rejection() {
    let mut vm = I18nVariantHistoryViewModel::from_snapshots(&build_mixed_snapshots())
        .expect("mixed snapshots");
    vm.dispatch(I18nVariantHistoryAction::SelectSnapshot {
        snapshot_id: "snap-001".to_string(),
    })
    .expect("select snap-001");
    vm.dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
        target_snapshot_id: "snap-001".to_string(),
    })
    .expect("precheck rollback");

    let view = vm.project_view();
    assert!(view.verify_digest());

    // JSON / RON 规范 LF 结尾与 *_into 缓冲复用逐字节一致
    let json_owned = format_i18n_variant_history_view_json(&view);
    assert!(json_owned.ends_with('\n'));
    assert!(!json_owned.contains('\r'));
    let mut json_buf = String::from("dirty-prefix-payload");
    format_i18n_variant_history_view_json_into(&view, &mut json_buf);
    assert_eq!(json_owned, json_buf);
    assert_eq!(view.to_json(), json_owned);

    let ron_owned = format_i18n_variant_history_view_ron(&view);
    assert!(ron_owned.ends_with('\n'));
    assert!(!ron_owned.contains('\r'));
    let mut ron_buf = String::from("dirty-ron-prefix");
    format_i18n_variant_history_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron_owned, ron_buf);
    assert_eq!(view.to_ron(), ron_owned);

    let mut hex_buf = String::from("dirty-hex");
    view.digest_hex_into(&mut hex_buf);
    assert_eq!(hex_buf, view.digest_hex());
    vm.state_digest_hex_into(&mut hex_buf);
    assert_eq!(hex_buf, vm.state_digest_hex());

    // 严格往返解析一致
    let parsed_json =
        parse_i18n_variant_history_view_json_strict(&json_owned).expect("strict json roundtrip");
    assert_eq!(parsed_json, view);
    let parsed_ron =
        parse_i18n_variant_history_view_ron_strict(&ron_owned).expect("strict ron roundtrip");
    assert_eq!(parsed_ron, view);

    // 1. Schema 版本不匹配拦截（JSON & RON）
    let bad_schema_json = json_owned.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1);
    assert!(matches!(
        parse_i18n_variant_history_view_json_strict(&bad_schema_json),
        Err(I18nVariantHistoryCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
        })
    ));
    let bad_schema_ron = ron_owned.replacen("schema_version: 1", "schema_version: 99", 1);
    assert!(matches!(
        parse_i18n_variant_history_view_ron_strict(&bad_schema_ron),
        Err(I18nVariantHistoryCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
        })
    ));

    // 2. 未知字段拦截（JSON & RON）
    let unknown_json = json_owned.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"rogue_field\": 42,",
        1,
    );
    assert!(matches!(
        parse_i18n_variant_history_view_json_strict(&unknown_json),
        Err(I18nVariantHistoryCodecError::UnknownField { ref field, .. })
            if field == "rogue_field"
    ));
    let unknown_ron = ron_owned.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_field: 42,",
        1,
    );
    assert!(matches!(
        parse_i18n_variant_history_view_ron_strict(&unknown_ron),
        Err(I18nVariantHistoryCodecError::UnknownField { ref field, .. })
            if field == "rogue_field"
    ));

    // 3. 重复字段拦截（JSON & RON）
    let dup_json = json_owned.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        parse_i18n_variant_history_view_json_strict(&dup_json),
        Err(I18nVariantHistoryCodecError::DuplicateField { ref field, .. })
            if field == "schema_version"
    ));
    let dup_ron = ron_owned.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    schema_version: 1,",
        1,
    );
    assert!(matches!(
        parse_i18n_variant_history_view_ron_strict(&dup_ron),
        Err(I18nVariantHistoryCodecError::DuplicateField { ref field, .. })
            if field == "schema_version"
    ));

    // 4. 缺失必填字段拦截（JSON & RON）
    let missing_json =
        json_owned.replacen("  \"sort_order\": \"revision_desc_then_id_asc\",\n", "", 1);
    assert!(matches!(
        parse_i18n_variant_history_view_json_strict(&missing_json),
        Err(I18nVariantHistoryCodecError::MissingField {
            field: "sort_order",
            ..
        })
    ));
    let missing_ron = ron_owned.replacen("    sort_order: \"revision_desc_then_id_asc\",\n", "", 1);
    assert!(matches!(
        parse_i18n_variant_history_view_ron_strict(&missing_ron),
        Err(I18nVariantHistoryCodecError::MissingField {
            field: "sort_order",
            ..
        })
    ));

    // 5. 载荷篡改导致 BLAKE3 指纹不匹配（JSON & RON）
    let tampered_json = json_owned.replacen("\"view_revision\": 2", "\"view_revision\": 999", 1);
    assert!(matches!(
        parse_i18n_variant_history_view_json_strict(&tampered_json),
        Err(I18nVariantHistoryCodecError::DigestMismatch {
            context: "I18nVariantHistoryView",
            ..
        })
    ));
    let tampered_ron = ron_owned.replacen("view_revision: 2", "view_revision: 999", 1);
    assert!(matches!(
        parse_i18n_variant_history_view_ron_strict(&tampered_ron),
        Err(I18nVariantHistoryCodecError::DigestMismatch {
            context: "I18nVariantHistoryView",
            ..
        })
    ));
}

#[test]
fn i18n_variant_history_input_validation_rejects_duplicates_and_bad_locales() {
    // 多个活跃快照应被拒绝
    let multi_active = vec![
        I18nVariantSnapshotInput::new("a-1", "1.0.0", 1, VariantIntegrityStatus::Verified)
            .with_active(true),
        I18nVariantSnapshotInput::new("a-2", "1.0.1", 2, VariantIntegrityStatus::Verified)
            .with_active(true),
    ];
    let err = I18nVariantHistoryViewModel::from_snapshots(&multi_active)
        .expect_err("multiple active snapshots must fail");
    assert_eq!(err.code(), "E_UI_I18N_HISTORY_MULTIPLE_ACTIVE_SNAPSHOTS");

    // 同一快照内重复变体键（规范化后冲突）应被拒绝
    let dup_var = vec![
        I18nVariantSnapshotInput::new("d-1", "1.0.0", 1, VariantIntegrityStatus::Verified)
            .with_variants([
                VariantAssetEntryInput::new(
                    "ui/btn",
                    "zh_cn",
                    VariantAssetKind::TextureAtlas,
                    "a.ktx2",
                    "1111",
                    10,
                ),
                VariantAssetEntryInput::new(
                    "ui/btn",
                    "zh-CN",
                    VariantAssetKind::TextureAtlas,
                    "b.ktx2",
                    "2222",
                    20,
                ),
            ]),
    ];
    let err_dup = I18nVariantHistoryViewModel::from_snapshots(&dup_var)
        .expect_err("duplicate variant key after locale normalization must fail");
    assert_eq!(err_dup.code(), "E_UI_I18N_HISTORY_DUPLICATE_VARIANT_KEY");

    // 非法语言标签应被拒绝
    let bad_locale = vec![
        I18nVariantSnapshotInput::new("l-1", "1.0.0", 1, VariantIntegrityStatus::Verified)
            .with_variant(VariantAssetEntryInput::new(
                "ui/btn",
                "en US!",
                VariantAssetKind::TextureAtlas,
                "a.ktx2",
                "1111",
                10,
            )),
    ];
    let err_loc = I18nVariantHistoryViewModel::from_snapshots(&bad_locale)
        .expect_err("invalid locale tag must fail");
    assert_eq!(err_loc.code(), "E_UI_I18N_HISTORY_INVALID_LOCALE_TAG");
}
