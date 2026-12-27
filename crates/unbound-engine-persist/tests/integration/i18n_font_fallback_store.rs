use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE, I18N_FONT_FALLBACK_SCHEMA_VERSION,
    I18nFontFallbackDiffKind, I18nFontFallbackEntry, I18nFontFallbackFaultInjection,
    I18nFontFallbackPolicySnapshot, I18nFontFallbackRecoverySource, I18nFontFallbackRole,
    I18nFontFallbackStore, I18nFontFallbackStoreConfig, I18nFontFallbackStoreError,
    I18nFontScriptProfile, I18nGlyphCoverageDiagnostic, I18nGlyphCoverageStatus,
    I18nLocaleFontPolicy, diff_i18n_font_fallback_snapshots,
    parse_i18n_font_fallback_snapshot_json_bytes, parse_i18n_font_fallback_snapshot_json_str,
    parse_i18n_font_fallback_snapshot_ron_bytes, parse_i18n_font_fallback_snapshot_ron_str,
    to_canonical_i18n_font_fallback_snapshot_json,
    to_canonical_i18n_font_fallback_snapshot_json_into,
    to_canonical_i18n_font_fallback_snapshot_ron,
    to_canonical_i18n_font_fallback_snapshot_ron_into, validate_i18n_font_virtual_path,
};

fn digest_hex(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

fn font_entry(
    family: &str,
    path: &str,
    script: I18nFontScriptProfile,
    role: I18nFontFallbackRole,
    weight: u16,
    size_adjust_bps: u32,
    glyphs: u32,
) -> I18nFontFallbackEntry {
    I18nFontFallbackEntry::new(
        family,
        path,
        script,
        role,
        weight,
        size_adjust_bps,
        digest_hex(format!("{family}:{path}").as_bytes()),
        glyphs,
    )
    .expect("valid font entry")
}

fn build_snapshot(seq: u64, with_ar: bool, upgrade_cjk: bool) -> I18nFontFallbackPolicySnapshot {
    let en_policy = I18nLocaleFontPolicy::new(
        "en-US",
        I18nFontScriptProfile::Latin,
        false,
        9_900,
        vec![
            font_entry(
                "Inter",
                "fonts/latin/Inter-Regular.ttf",
                I18nFontScriptProfile::Latin,
                I18nFontFallbackRole::Primary,
                400,
                10_000,
                2_600,
            ),
            font_entry(
                "Noto Color Emoji",
                "fonts/emoji/NotoColorEmoji.ttf",
                I18nFontScriptProfile::Emoji,
                I18nFontFallbackRole::EmojiFallback,
                400,
                10_500,
                3_800,
            ),
            font_entry(
                "Unbound LastResort",
                "fonts/fallback/LastResort.otf",
                I18nFontScriptProfile::Symbol,
                I18nFontFallbackRole::LastResort,
                400,
                10_000,
                65_000,
            ),
        ],
    )
    .expect("en policy");

    let cjk_chain = if upgrade_cjk {
        vec![
            font_entry(
                "Source Han Sans SC",
                "fonts/cjk/SourceHanSansSC-Regular.otf",
                I18nFontScriptProfile::Cjk,
                I18nFontFallbackRole::Primary,
                400,
                10_200,
                65_535,
            ),
            font_entry(
                "Inter",
                "fonts/latin/Inter-Regular.ttf",
                I18nFontScriptProfile::Latin,
                I18nFontFallbackRole::ScriptFallback,
                400,
                10_000,
                2_600,
            ),
            font_entry(
                "Noto Color Emoji",
                "fonts/emoji/NotoColorEmoji.ttf",
                I18nFontScriptProfile::Emoji,
                I18nFontFallbackRole::EmojiFallback,
                400,
                10_500,
                3_800,
            ),
        ]
    } else {
        vec![
            font_entry(
                "Noto Sans CJK SC",
                "fonts/cjk/NotoSansCJKsc-Regular.otf",
                I18nFontScriptProfile::Cjk,
                I18nFontFallbackRole::Primary,
                400,
                10_000,
                42_000,
            ),
            font_entry(
                "Inter",
                "fonts/latin/Inter-Regular.ttf",
                I18nFontScriptProfile::Latin,
                I18nFontFallbackRole::ScriptFallback,
                400,
                10_000,
                2_600,
            ),
        ]
    };

    let zh_policy = I18nLocaleFontPolicy::new(
        "zh-Hans-CN",
        I18nFontScriptProfile::Cjk,
        false,
        9_500,
        cjk_chain,
    )
    .expect("zh policy");

    let mut policies = vec![en_policy, zh_policy];

    let mut diagnostics = vec![
        I18nGlyphCoverageDiagnostic::new(
            "en-US",
            I18nFontScriptProfile::Latin,
            500,
            500,
            BTreeSet::new(),
            I18nGlyphCoverageStatus::Full,
            vec![String::from("Inter")],
        )
        .expect("en diag"),
        I18nGlyphCoverageDiagnostic::new(
            "zh-Hans-CN",
            I18nFontScriptProfile::Cjk,
            1_000,
            if upgrade_cjk { 1_000 } else { 960 },
            if upgrade_cjk {
                BTreeSet::new()
            } else {
                BTreeSet::from([0x9F99, 0x9F9F])
            },
            if upgrade_cjk {
                I18nGlyphCoverageStatus::Full
            } else {
                I18nGlyphCoverageStatus::Degraded
            },
            if upgrade_cjk {
                vec![String::from("Source Han Sans SC"), String::from("Inter")]
            } else {
                vec![String::from("Noto Sans CJK SC"), String::from("Inter")]
            },
        )
        .expect("zh diag"),
    ];

    if with_ar {
        policies.push(
            I18nLocaleFontPolicy::new(
                "ar-SA",
                I18nFontScriptProfile::Rtl,
                true,
                9_200,
                vec![
                    font_entry(
                        "Noto Naskh Arabic",
                        "fonts/rtl/NotoNaskhArabic-Regular.ttf",
                        I18nFontScriptProfile::Rtl,
                        I18nFontFallbackRole::Primary,
                        400,
                        10_400,
                        1_950,
                    ),
                    font_entry(
                        "Inter",
                        "fonts/latin/Inter-Regular.ttf",
                        I18nFontScriptProfile::Latin,
                        I18nFontFallbackRole::ScriptFallback,
                        400,
                        10_000,
                        2_600,
                    ),
                ],
            )
            .expect("ar policy"),
        );
        diagnostics.push(
            I18nGlyphCoverageDiagnostic::new(
                "ar-SA",
                I18nFontScriptProfile::Rtl,
                400,
                380,
                BTreeSet::from([0x0600, 0x06DD]),
                I18nGlyphCoverageStatus::Degraded,
                vec![String::from("Noto Naskh Arabic")],
            )
            .expect("ar diag"),
        );
    }

    let mut tags = BTreeSet::new();
    tags.insert(String::from("spec-297"));
    tags.insert(format!("seq-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("channel"), String::from("release"));
    metadata.insert(String::from("seq_label"), format!("v{seq}"));

    I18nFontFallbackPolicySnapshot::with_metadata(
        seq,
        "en-US",
        policies,
        diagnostics,
        tags,
        metadata,
    )
    .expect("valid snapshot")
}

#[test]
fn atomic_save_load_roundtrip_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nFontFallbackStore::new(temp.path());

    assert_eq!(store.load_active().expect("empty active"), None);
    assert!(store.list_history().expect("empty history").is_empty());

    let snap1 = build_snapshot(1, false, false);
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.previous_active_seq, None);
    assert!(report1.pruned_sequences.is_empty());
    assert_eq!(report1.retained_history_count, 1);

    let loaded1 = store
        .load_active()
        .expect("load active 1")
        .expect("active present");
    assert_eq!(loaded1, snap1);
    assert!(!store.active_backup_path().exists());

    // 非单调逻辑序号必须被拒绝
    let dup_seq = build_snapshot(1, true, false);
    assert!(matches!(
        store.save_snapshot(&dup_seq),
        Err(I18nFontFallbackStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));

    // 故障注入：替换前中止与替换中自动回滚均应保持 seq 1 完整无损
    let snap2 = build_snapshot(2, true, true);
    assert!(matches!(
        store.save_snapshot_with_fault(&snap2, I18nFontFallbackFaultInjection::FailBeforeReplace),
        Err(I18nFontFallbackStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.load_active().expect("still seq 1").expect("active"),
        snap1
    );
    assert!(!store.history_snapshot_path(2).exists());

    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            I18nFontFallbackFaultInjection::FailDuringReplaceRollback
        ),
        Err(I18nFontFallbackStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("still seq 1 after rollback")
            .expect("active"),
        snap1
    );
    assert!(!store.active_backup_path().exists());

    // 正常保存 seq 2
    let report2 = store.save_snapshot(&snap2).expect("save seq 2");
    assert_eq!(report2.saved_seq, 2);
    assert_eq!(report2.previous_active_seq, Some(1));
    assert_eq!(report2.retained_history_count, 2);
    assert_eq!(
        store.load_active().expect("load active 2").expect("active"),
        snap2
    );
}

#[test]
fn bounded_history_pruning_and_sequence_rollback_work_deterministically() {
    let temp = TempDir::new().expect("tempdir");
    let config = I18nFontFallbackStoreConfig {
        max_history: 3,
        max_quarantine_files: 8,
    };
    let store = I18nFontFallbackStore::with_config(temp.path(), config).expect("store");

    let mut saved_snaps = Vec::new();
    for seq in 1..=5_u64 {
        let snap = build_snapshot(seq, seq % 2 == 0, seq >= 3);
        let report = store.save_snapshot(&snap).expect("save snapshot");
        if seq <= 3 {
            assert!(report.pruned_sequences.is_empty());
        } else {
            assert_eq!(report.pruned_sequences, vec![seq - 3]);
        }
        assert_eq!(
            report.retained_history_count,
            usize::try_from(seq.min(3)).expect("usize")
        );
        saved_snaps.push(snap);
    }

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.snapshot_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);
    assert_eq!(
        history[0].min_coverage_bps,
        I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE
    );
    assert_eq!(history[1].min_coverage_bps, 9_500);

    // 已被淘汰的最旧版本无法再加载
    assert!(matches!(
        store.load_history_sequence(1),
        Err(I18nFontFallbackStoreError::SnapshotNotFound { sequence: 1 })
    ));
    assert!(matches!(
        store.load_history_sequence(2),
        Err(I18nFontFallbackStoreError::SnapshotNotFound { sequence: 2 })
    ));

    // 回滚故障注入：原激活版本 5 不受影响
    assert!(matches!(
        store.rollback_to_sequence_with_fault(
            3,
            I18nFontFallbackFaultInjection::FailDuringReplaceRollback
        ),
        Err(I18nFontFallbackStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("seq 5")
            .snapshot_seq,
        5
    );

    // 正常回滚至历史版本 3
    let rb = store.rollback_to_sequence(3).expect("rollback to 3");
    assert_eq!(rb.previous_active_seq, Some(5));
    assert_eq!(rb.restored_seq, 3);
    assert_eq!(rb.content_blake3_hex, saved_snaps[2].content_blake3_hex);

    let active_after_rb = store.load_active().expect("active").expect("present");
    assert_eq!(active_after_rb, saved_snaps[2]);
}

#[test]
fn diff_snapshots_reports_fallback_chain_changes_and_coverage_deltas() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nFontFallbackStore::new(temp.path());

    let snap1 = build_snapshot(1, false, false);
    let snap2 = build_snapshot(2, true, true);

    store.save_snapshot(&snap1).expect("save 1");
    store.save_snapshot(&snap2).expect("save 2");

    let diff_direct = diff_i18n_font_fallback_snapshots(&snap1, &snap2).expect("direct diff");
    let diff_store = store.diff_sequences(1, 2).expect("store diff");
    assert_eq!(diff_direct, diff_store);

    assert_eq!(diff_direct.from_seq, 1);
    assert_eq!(diff_direct.to_seq, 2);
    assert_eq!(diff_direct.added_locale_count, 1);
    assert_eq!(diff_direct.removed_locale_count, 0);
    assert_eq!(diff_direct.modified_locale_count, 1);
    assert_eq!(diff_direct.unchanged_locale_count, 1);
    assert_eq!(diff_direct.locale_policy_diffs.len(), 2);

    // ar-SA 新增
    let ar_diff = &diff_direct.locale_policy_diffs[0];
    assert_eq!(ar_diff.locale_tag, "ar-SA");
    assert_eq!(ar_diff.kind, I18nFontFallbackDiffKind::Added);
    assert!(ar_diff.added_fonts.contains("Noto Naskh Arabic"));
    assert!(ar_diff.removed_fonts.is_empty());

    // zh-Hans-CN 修改（替换主字体并新增 Emoji 回退）
    let zh_diff = &diff_direct.locale_policy_diffs[1];
    assert_eq!(zh_diff.locale_tag, "zh-Hans-CN");
    assert_eq!(zh_diff.kind, I18nFontFallbackDiffKind::Modified);
    assert!(zh_diff.added_fonts.contains("Source Han Sans SC"));
    assert!(zh_diff.added_fonts.contains("Noto Color Emoji"));
    assert!(zh_diff.removed_fonts.contains("Noto Sans CJK SC"));
    assert!(!zh_diff.reordered);

    // 验证覆盖率差异：ar-SA 新增 (9500 bps)，zh-Hans-CN 从 9600 bps 升至 10000 bps (+400 bps)
    assert_eq!(diff_direct.coverage_diffs.len(), 2);
    let ar_cov = &diff_direct.coverage_diffs[0];
    assert_eq!(ar_cov.locale_tag, "ar-SA");
    assert_eq!(ar_cov.kind, I18nFontFallbackDiffKind::Added);
    assert_eq!(ar_cov.coverage_bps_delta, 9_500);

    let zh_cov = &diff_direct.coverage_diffs[1];
    assert_eq!(zh_cov.locale_tag, "zh-Hans-CN");
    assert_eq!(zh_cov.kind, I18nFontFallbackDiffKind::Modified);
    assert_eq!(zh_cov.covered_codepoints_delta, 40);
    assert_eq!(zh_cov.missing_codepoints_delta, -40);
    assert_eq!(zh_cov.coverage_bps_delta, 400);
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    // 场景 A: 半写崩溃（残留 .tmp + 损坏主文件 + 完好 .bak）-> 隔离坏主文件并从 .bak 无损恢复
    let temp_a = TempDir::new().expect("tempdir a");
    let store_a = I18nFontFallbackStore::new(temp_a.path());
    let snap1 = build_snapshot(1, false, false);
    let snap2 = build_snapshot(2, true, true);
    store_a.save_snapshot(&snap1).expect("save 1");

    assert!(matches!(
        store_a.save_snapshot_with_fault(
            &snap2,
            I18nFontFallbackFaultInjection::SimulateHalfWriteCrash
        ),
        Err(I18nFontFallbackStoreError::CrashSimulated { .. })
    ));
    assert!(store_a.load_active().is_err());

    let safe_a = store_a.load_active_safe().expect("safe load recovers");
    assert_eq!(safe_a.snapshot, Some(snap1.clone()));
    let rep_a = safe_a.recovery_report.expect("recovery report present");
    assert_eq!(
        rep_a.active_recovery_source,
        I18nFontFallbackRecoverySource::BackupFile
    );
    assert_eq!(rep_a.active_seq, Some(1));
    assert!(!rep_a.removed_temp_files.is_empty());
    assert_eq!(rep_a.quarantined_files.len(), 1);
    assert_eq!(store_a.list_quarantined_files().expect("q").len(), 1);

    // 幂等二次恢复应无额外动作
    let rep_a2 = store_a.recover().expect("idempotent recover");
    assert!(!rep_a2.had_recovery_actions());
    assert_eq!(
        rep_a2.active_recovery_source,
        I18nFontFallbackRecoverySource::PrimaryIntact
    );

    // 场景 B: 主激活文件被篡改字节（无 .bak），同时历史 seq 2 schema 被篡改 -> 隔离两个坏文件并降级至 seq 1
    let temp_b = TempDir::new().expect("tempdir b");
    let store_b = I18nFontFallbackStore::new(temp_b.path());
    store_b.save_snapshot(&snap1).expect("save 1");
    store_b.save_snapshot(&snap2).expect("save 2");

    let active_ron = fs::read_to_string(store_b.active_snapshot_path()).expect("read active");
    let tampered_active = active_ron.replace("glyph_count: 65535", "glyph_count: 12345");
    fs::write(store_b.active_snapshot_path(), tampered_active).expect("write tampered active");

    let bad_schema_hist =
        fs::read_to_string(store_b.history_snapshot_path(2)).expect("read hist 2");
    let tampered_schema = bad_schema_hist.replace(
        &format!("schema_version: {I18N_FONT_FALLBACK_SCHEMA_VERSION}"),
        "schema_version: 99",
    );
    fs::write(store_b.history_snapshot_path(2), tampered_schema).expect("write bad schema hist");

    assert!(matches!(
        store_b.load_active(),
        Err(I18nFontFallbackStoreError::IntegrityMismatch { .. })
    ));

    let safe_b = store_b.load_active_safe().expect("safe load fallback");
    assert_eq!(safe_b.snapshot, Some(snap1.clone()));
    let rep_b = safe_b.recovery_report.expect("report b");
    assert_eq!(
        rep_b.active_recovery_source,
        I18nFontFallbackRecoverySource::LatestValidHistory
    );
    assert_eq!(rep_b.active_seq, Some(1));
    assert_eq!(rep_b.quarantined_files.len(), 2);
    assert_eq!(store_b.list_quarantined_files().expect("q b").len(), 2);

    // 场景 C: 唯一激活文件与历史均损坏 -> 隔离坏文件后安全降级为空状态
    let temp_c = TempDir::new().expect("tempdir c");
    let store_c = I18nFontFallbackStore::new(temp_c.path());
    store_c.save_snapshot(&snap1).expect("save 1");
    fs::write(store_c.active_snapshot_path(), b"\xff\xfe\xfd").expect("corrupt active");
    fs::write(store_c.history_snapshot_path(1), b"not-valid-ron(((").expect("corrupt hist");

    let safe_c = store_c.load_active_safe().expect("degrade to empty");
    assert_eq!(safe_c.snapshot, None);
    let rep_c = safe_c.recovery_report.expect("report c");
    assert_eq!(
        rep_c.active_recovery_source,
        I18nFontFallbackRecoverySource::DegradedToEmpty
    );
    assert_eq!(rep_c.quarantined_files.len(), 2);
    assert!(!store_c.active_snapshot_path().exists());
}

#[test]
fn cross_input_order_determinism_and_ron_json_into_buffer_reuse_are_byte_identical() {
    let p_en = I18nLocaleFontPolicy::new(
        "en-us",
        I18nFontScriptProfile::Latin,
        false,
        9_900,
        vec![font_entry(
            "Inter",
            "fonts/latin/Inter-Regular.ttf",
            I18nFontScriptProfile::Latin,
            I18nFontFallbackRole::Primary,
            400,
            10_000,
            2_600,
        )],
    )
    .expect("p_en");
    let p_zh = I18nLocaleFontPolicy::new(
        "zh-hans-cn",
        I18nFontScriptProfile::Cjk,
        false,
        9_500,
        vec![font_entry(
            "Noto Sans CJK SC",
            "fonts/cjk/NotoSansCJKsc-Regular.otf",
            I18nFontScriptProfile::Cjk,
            I18nFontFallbackRole::Primary,
            400,
            10_000,
            42_000,
        )],
    )
    .expect("p_zh");
    let p_ar = I18nLocaleFontPolicy::new(
        "ar-sa",
        I18nFontScriptProfile::Rtl,
        true,
        9_200,
        vec![font_entry(
            "Noto Naskh Arabic",
            "fonts/rtl/NotoNaskhArabic-Regular.ttf",
            I18nFontScriptProfile::Rtl,
            I18nFontFallbackRole::Primary,
            400,
            10_400,
            1_950,
        )],
    )
    .expect("p_ar");

    let d_en = I18nGlyphCoverageDiagnostic::new(
        "en-us",
        I18nFontScriptProfile::Latin,
        500,
        500,
        BTreeSet::new(),
        I18nGlyphCoverageStatus::Full,
        vec![String::from("Inter")],
    )
    .expect("d_en");
    let d_zh = I18nGlyphCoverageDiagnostic::new(
        "zh-hans-cn",
        I18nFontScriptProfile::Cjk,
        1_000,
        980,
        BTreeSet::from([0x9F99]),
        I18nGlyphCoverageStatus::Degraded,
        vec![String::from("Noto Sans CJK SC")],
    )
    .expect("d_zh");
    let d_ar = I18nGlyphCoverageDiagnostic::new(
        "ar-sa",
        I18nFontScriptProfile::Rtl,
        400,
        380,
        BTreeSet::from([0x0600, 0x06DD]),
        I18nGlyphCoverageStatus::Degraded,
        vec![String::from("Noto Naskh Arabic")],
    )
    .expect("d_ar");

    let mut tags_a = BTreeSet::new();
    tags_a.insert(String::from("beta"));
    tags_a.insert(String::from("alpha"));

    let mut tags_b = BTreeSet::new();
    tags_b.insert(String::from("alpha"));
    tags_b.insert(String::from("beta"));

    let mut meta_a = BTreeMap::new();
    meta_a.insert(String::from("z_key"), String::from("z_val"));
    meta_a.insert(String::from("a_key"), String::from("a_val"));

    let mut meta_b = BTreeMap::new();
    meta_b.insert(String::from("a_key"), String::from("a_val"));
    meta_b.insert(String::from("z_key"), String::from("z_val"));

    let snap_order_1 = I18nFontFallbackPolicySnapshot::with_metadata(
        7,
        "en-us",
        vec![p_zh.clone(), p_ar.clone(), p_en.clone()],
        vec![d_ar.clone(), d_zh.clone(), d_en.clone()],
        tags_a,
        meta_a,
    )
    .expect("snap 1");

    let snap_order_2 = I18nFontFallbackPolicySnapshot::with_metadata(
        7,
        "EN-US",
        vec![p_en, p_zh, p_ar],
        vec![d_en, d_ar, d_zh],
        tags_b,
        meta_b,
    )
    .expect("snap 2");

    assert_eq!(snap_order_1, snap_order_2);
    assert_eq!(
        snap_order_1.policy_blake3_hex,
        snap_order_2.policy_blake3_hex
    );
    assert_eq!(
        snap_order_1.content_blake3_hex,
        snap_order_2.content_blake3_hex
    );

    // 规范 LF 结尾 RON 往返 + *_into 脏缓冲复用逐字节一致
    let ron_1 = to_canonical_i18n_font_fallback_snapshot_ron(&snap_order_1).expect("ron 1");
    let ron_2 = snap_order_2.to_canonical_ron().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(ron_1.ends_with('\n'));
    assert!(!ron_1.contains('\r'));

    let mut ron_buf = String::from("dirty-stale-ron-buffer-content\r\n");
    to_canonical_i18n_font_fallback_snapshot_ron_into(&snap_order_1, &mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());
    snap_order_2
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into 2");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());

    let parsed_ron_str = parse_i18n_font_fallback_snapshot_ron_str(&ron_1).expect("parse ron str");
    let parsed_ron_bytes =
        parse_i18n_font_fallback_snapshot_ron_bytes(ron_1.as_bytes(), "test.ron")
            .expect("parse bytes");
    assert_eq!(parsed_ron_str, snap_order_1);
    assert_eq!(parsed_ron_bytes, snap_order_1);

    // 规范 LF 结尾 JSON 往返 + *_into 脏缓冲复用逐字节一致
    let json_1 = to_canonical_i18n_font_fallback_snapshot_json(&snap_order_1).expect("json 1");
    let json_2 = snap_order_2.to_canonical_json().expect("json 2");
    assert_eq!(json_1, json_2);
    assert!(json_1.ends_with('\n'));
    assert!(!json_1.contains('\r'));

    let mut json_buf = String::from("{\"stale\": true}\r\n");
    to_canonical_i18n_font_fallback_snapshot_json_into(&snap_order_1, &mut json_buf)
        .expect("json into");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());
    snap_order_2
        .to_canonical_json_into(&mut json_buf)
        .expect("json into 2");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());

    let parsed_json_str =
        parse_i18n_font_fallback_snapshot_json_str(&json_1).expect("parse json str");
    let parsed_json_bytes =
        parse_i18n_font_fallback_snapshot_json_bytes(json_1.as_bytes(), "test.json")
            .expect("parse json bytes");
    assert_eq!(parsed_json_str, snap_order_1);
    assert_eq!(parsed_json_bytes, snap_order_1);

    // 安全路径与未知字段拒绝
    assert!(matches!(
        validate_i18n_font_virtual_path("../escape/font.ttf"),
        Err(I18nFontFallbackStoreError::InvalidVirtualPath { .. })
    ));
    assert!(matches!(
        validate_i18n_font_virtual_path("engine/internal/secret.ttf"),
        Err(I18nFontFallbackStoreError::ReservedVirtualPath { .. })
    ));
    let bad_json = json_1.replace(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unknown_extra\": 42,",
    );
    assert!(matches!(
        parse_i18n_font_fallback_snapshot_json_str(&bad_json),
        Err(I18nFontFallbackStoreError::JsonCodec { .. })
    ));
}
