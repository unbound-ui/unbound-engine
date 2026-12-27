use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18N_VARIANT_COVERAGE_BPS_SCALE, I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION,
    I18nVariantActiveRecoverySource, I18nVariantAssetKind, I18nVariantDiffKind, I18nVariantEntry,
    I18nVariantFaultInjection, I18nVariantLayerTier, I18nVariantManifestSnapshot,
    I18nVariantOrigin, I18nVariantStore, I18nVariantStoreConfig, I18nVariantStoreError,
    diff_i18n_variant_snapshots, parse_i18n_variant_snapshot_json_bytes,
    parse_i18n_variant_snapshot_json_str, parse_i18n_variant_snapshot_ron_bytes,
    parse_i18n_variant_snapshot_ron_str, to_canonical_i18n_variant_snapshot_json,
    to_canonical_i18n_variant_snapshot_json_into, to_canonical_i18n_variant_snapshot_ron,
    to_canonical_i18n_variant_snapshot_ron_into, validate_i18n_variant_virtual_path,
};

fn digest_hex(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

fn base_origin() -> I18nVariantOrigin {
    I18nVariantOrigin::new("base", I18nVariantLayerTier::Base, 0).expect("base origin")
}

fn mod_origin(id: &str, prio: i32) -> I18nVariantOrigin {
    I18nVariantOrigin::new(id, I18nVariantLayerTier::Mod(prio), 200 + prio).expect("mod origin")
}

fn patch_origin(id: &str, prio: i32) -> I18nVariantOrigin {
    I18nVariantOrigin::new(id, I18nVariantLayerTier::Patch(prio), 300 + prio).expect("patch origin")
}

fn sample_registered_assets() -> BTreeMap<String, I18nVariantAssetKind> {
    let mut map = BTreeMap::new();
    map.insert(String::from("ui/title.png"), I18nVariantAssetKind::Texture);
    map.insert(String::from("audio/intro.ogg"), I18nVariantAssetKind::Audio);
    map.insert(String::from("subs/ch1.srt"), I18nVariantAssetKind::Subtitle);
    map.insert(
        String::from("narrative/act1.ron"),
        I18nVariantAssetKind::Narrative,
    );
    map
}

fn sample_entry(
    logical_path: &str,
    kind: I18nVariantAssetKind,
    locale_tag: &str,
    variant_path: &str,
    origin: I18nVariantOrigin,
    seed: &[u8],
    byte_size: u64,
) -> I18nVariantEntry {
    I18nVariantEntry::new(
        logical_path,
        kind,
        locale_tag,
        variant_path,
        origin,
        digest_hex(seed),
        byte_size,
    )
    .expect("valid sample entry")
}

fn build_snapshot(seq: u64, extra_ja: bool, mod_override_zh: bool) -> I18nVariantManifestSnapshot {
    let mut entries = vec![
        sample_entry(
            "ui/title.png",
            I18nVariantAssetKind::Texture,
            "en-US",
            "ui/l10n/en-US/title.png",
            base_origin(),
            b"title-en",
            1024,
        ),
        sample_entry(
            "audio/intro.ogg",
            I18nVariantAssetKind::Audio,
            "en-US",
            "audio/l10n/en-US/intro.ogg",
            base_origin(),
            b"intro-en",
            4096,
        ),
        sample_entry(
            "subs/ch1.srt",
            I18nVariantAssetKind::Subtitle,
            "en-US",
            "subs/l10n/en-US/ch1.srt",
            base_origin(),
            b"subs-en",
            512,
        ),
        sample_entry(
            "narrative/act1.ron",
            I18nVariantAssetKind::Narrative,
            "en-US",
            "narrative/l10n/en-US/act1.ron",
            base_origin(),
            b"act1-en",
            2048,
        ),
        sample_entry(
            "ui/title.png",
            I18nVariantAssetKind::Texture,
            "zh-Hant-TW",
            if mod_override_zh {
                "ui/mod_tw/title.png"
            } else {
                "ui/l10n/zh-Hant-TW/title.png"
            },
            if mod_override_zh {
                mod_origin("mod.tw_pack", 10)
            } else {
                base_origin()
            },
            if mod_override_zh {
                b"title-zh-mod"
            } else {
                b"title-zh-base"
            },
            if mod_override_zh { 2048 } else { 1536 },
        ),
        sample_entry(
            "subs/ch1.srt",
            I18nVariantAssetKind::Subtitle,
            "zh-Hant-TW",
            "subs/l10n/zh-Hant-TW/ch1.srt",
            base_origin(),
            b"subs-zh",
            768,
        ),
    ];

    if extra_ja {
        entries.push(sample_entry(
            "audio/intro.ogg",
            I18nVariantAssetKind::Audio,
            "ja-JP",
            "audio/patch/ja-JP/intro.ogg",
            patch_origin("hotfix.ja", 1),
            b"intro-ja",
            8192,
        ));
    }

    let mut tags = BTreeSet::new();
    tags.insert(String::from("spec-297"));
    tags.insert(format!("seq-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("channel"), String::from("release"));
    metadata.insert(String::from("seq_label"), format!("v{seq}"));

    I18nVariantManifestSnapshot::with_metadata(
        seq,
        "en-US",
        sample_registered_assets(),
        entries,
        tags,
        metadata,
    )
    .expect("valid snapshot")
}

#[test]
fn atomic_save_load_roundtrip_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nVariantStore::new(temp.path());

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

    // 非单调序号必须被拒绝
    let dup_seq = build_snapshot(1, true, false);
    assert!(matches!(
        store.save_snapshot(&dup_seq),
        Err(I18nVariantStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));

    // 故障注入：替换前中止与替换中自动回滚均应保持 seq 1 完整无损
    let snap2 = build_snapshot(2, true, true);
    assert!(matches!(
        store.save_snapshot_with_fault(&snap2, I18nVariantFaultInjection::FailBeforeReplace),
        Err(I18nVariantStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.load_active().expect("still seq 1").expect("active"),
        snap1
    );
    assert!(!store.history_snapshot_path(2).exists());

    assert!(matches!(
        store
            .save_snapshot_with_fault(&snap2, I18nVariantFaultInjection::FailDuringReplaceRollback),
        Err(I18nVariantStoreError::RolledBack { .. })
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
fn bounded_history_eviction_and_sequence_rollback_work_deterministically() {
    let temp = TempDir::new().expect("tempdir");
    let config = I18nVariantStoreConfig {
        max_history: 3,
        max_quarantine_files: 8,
    };
    let store = I18nVariantStore::with_config(temp.path(), config).expect("store");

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

    // 已被淘汰的最旧版本无法再加载
    assert!(matches!(
        store.load_history_sequence(1),
        Err(I18nVariantStoreError::SnapshotNotFound { sequence: 1 })
    ));
    assert!(matches!(
        store.load_history_sequence(2),
        Err(I18nVariantStoreError::SnapshotNotFound { sequence: 2 })
    ));

    // 回滚故障注入：原激活版本 5 不受影响
    assert!(matches!(
        store.rollback_to_sequence_with_fault(
            3,
            I18nVariantFaultInjection::FailDuringReplaceRollback
        ),
        Err(I18nVariantStoreError::RolledBack { .. })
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
fn diff_snapshots_reports_variant_changes_and_integer_locale_coverage_deltas() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nVariantStore::new(temp.path());

    // v1: 4 registered assets; en-US covers 4/4 (10000 bps), zh-Hant-TW covers 2/4 (5000 bps), ja-JP absent (0/4 = 0 bps)
    let snap1 = build_snapshot(1, false, false);
    // v2: zh-Hant-TW ui/title.png modified (+512 bytes), ja-JP audio/intro.ogg added (1/4 = 2500 bps),
    // and remove subs/ch1.srt for zh-Hant-TW so zh-Hant-TW drops to 1/4 (2500 bps)
    let mut v2_entries = snap1.entries.clone();
    v2_entries.retain(|e| !(e.logical_path == "subs/ch1.srt" && e.locale_tag == "zh-Hant-TW"));
    for e in &mut v2_entries {
        if e.logical_path == "ui/title.png" && e.locale_tag == "zh-Hant-TW" {
            e.variant_path = String::from("ui/mod_tw/title.png");
            e.origin = mod_origin("mod.tw_pack", 10);
            e.blake3_hex = digest_hex(b"title-zh-mod");
            e.byte_size = 2048;
        }
    }
    v2_entries.push(sample_entry(
        "audio/intro.ogg",
        I18nVariantAssetKind::Audio,
        "ja-JP",
        "audio/patch/ja-JP/intro.ogg",
        patch_origin("hotfix.ja", 1),
        b"intro-ja",
        8192,
    ));

    let snap2 =
        I18nVariantManifestSnapshot::new(2, "en-US", sample_registered_assets(), v2_entries)
            .expect("snap2");

    store.save_snapshot(&snap1).expect("save 1");
    store.save_snapshot(&snap2).expect("save 2");

    let diff_direct = diff_i18n_variant_snapshots(&snap1, &snap2).expect("direct diff");
    let diff_store = store.diff_sequences(1, 2).expect("store diff");
    assert_eq!(diff_direct, diff_store);

    assert_eq!(diff_direct.from_seq, 1);
    assert_eq!(diff_direct.to_seq, 2);
    assert_eq!(diff_direct.added_count, 1);
    assert_eq!(diff_direct.removed_count, 1);
    assert_eq!(diff_direct.modified_count, 1);
    assert_eq!(diff_direct.unchanged_count, 4);
    assert_eq!(diff_direct.entry_diffs.len(), 3);

    // 验证逐条差异按 (logical_path, locale_tag) 升序排列
    assert_eq!(diff_direct.entry_diffs[0].logical_path, "audio/intro.ogg");
    assert_eq!(diff_direct.entry_diffs[0].locale_tag, "ja-JP");
    assert_eq!(diff_direct.entry_diffs[0].kind, I18nVariantDiffKind::Added);

    assert_eq!(diff_direct.entry_diffs[1].logical_path, "subs/ch1.srt");
    assert_eq!(diff_direct.entry_diffs[1].locale_tag, "zh-Hant-TW");
    assert_eq!(
        diff_direct.entry_diffs[1].kind,
        I18nVariantDiffKind::Removed
    );

    assert_eq!(diff_direct.entry_diffs[2].logical_path, "ui/title.png");
    assert_eq!(diff_direct.entry_diffs[2].locale_tag, "zh-Hant-TW");
    assert_eq!(
        diff_direct.entry_diffs[2].kind,
        I18nVariantDiffKind::Modified
    );

    // 验证纯整数语言覆盖率（基点 0..=10_000）
    let en_cov = &diff_direct.locale_coverage_diffs["en-US"];
    assert_eq!(en_cov.before.coverage_bps, I18N_VARIANT_COVERAGE_BPS_SCALE);
    assert_eq!(en_cov.after.coverage_bps, I18N_VARIANT_COVERAGE_BPS_SCALE);
    assert_eq!(en_cov.coverage_bps_delta, 0);
    assert_eq!(en_cov.total_bytes_delta, 0);

    let zh_cov = &diff_direct.locale_coverage_diffs["zh-Hant-TW"];
    assert_eq!(zh_cov.before.covered_assets, 2);
    assert_eq!(zh_cov.after.covered_assets, 1);
    assert_eq!(zh_cov.before.coverage_bps, 5000);
    assert_eq!(zh_cov.after.coverage_bps, 2500);
    assert_eq!(zh_cov.covered_assets_delta, -1);
    assert_eq!(zh_cov.missing_assets_delta, 1);
    assert_eq!(zh_cov.coverage_bps_delta, -2500);
    assert_eq!(zh_cov.total_bytes_delta, (2048_i64) - (1536 + 768));

    let ja_cov = &diff_direct.locale_coverage_diffs["ja-JP"];
    assert_eq!(ja_cov.before.covered_assets, 0);
    assert_eq!(ja_cov.after.covered_assets, 1);
    assert_eq!(ja_cov.before.coverage_bps, 0);
    assert_eq!(ja_cov.after.coverage_bps, 2500);
    assert_eq!(ja_cov.coverage_bps_delta, 2500);
    assert_eq!(ja_cov.total_bytes_delta, 8192);
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    // 场景 A: 半写崩溃（残留 .tmp + 损坏主文件 + 完好 .bak）-> 隔离坏主文件并从 .bak 无损恢复
    let temp_a = TempDir::new().expect("tempdir a");
    let store_a = I18nVariantStore::new(temp_a.path());
    let snap1 = build_snapshot(1, false, false);
    let snap2 = build_snapshot(2, true, true);
    store_a.save_snapshot(&snap1).expect("save 1");

    assert!(matches!(
        store_a.save_snapshot_with_fault(&snap2, I18nVariantFaultInjection::SimulateHalfWriteCrash),
        Err(I18nVariantStoreError::CrashSimulated { .. })
    ));
    assert!(store_a.load_active().is_err());

    let safe_a = store_a.load_active_safe().expect("safe load recovers");
    assert_eq!(safe_a.snapshot, Some(snap1.clone()));
    let rep_a = safe_a.recovery_report.expect("recovery report present");
    assert_eq!(
        rep_a.active_recovery_source,
        I18nVariantActiveRecoverySource::BackupFile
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
        I18nVariantActiveRecoverySource::PrimaryIntact
    );

    // 场景 B: 主激活文件被篡改字节（无 .bak），同时历史 seq 2 也被篡改 -> 隔离两个坏文件并安全降级恢复至最新有效历史 seq 1
    let temp_b = TempDir::new().expect("tempdir b");
    let store_b = I18nVariantStore::new(temp_b.path());
    store_b.save_snapshot(&snap1).expect("save 1");
    store_b.save_snapshot(&snap2).expect("save 2");

    let active_ron = fs::read_to_string(store_b.active_snapshot_path()).expect("read active");
    let tampered_active = active_ron.replace("byte_size: 8192", "byte_size: 9999");
    fs::write(store_b.active_snapshot_path(), tampered_active).expect("write tampered active");

    let bad_schema_hist =
        fs::read_to_string(store_b.history_snapshot_path(2)).expect("read hist 2");
    let tampered_schema = bad_schema_hist.replace(
        &format!("schema_version: {I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION}"),
        "schema_version: 99",
    );
    fs::write(store_b.history_snapshot_path(2), tampered_schema).expect("write bad schema hist");

    assert!(matches!(
        store_b.load_active(),
        Err(I18nVariantStoreError::IntegrityMismatch { .. })
    ));

    let safe_b = store_b.load_active_safe().expect("safe load fallback");
    assert_eq!(safe_b.snapshot, Some(snap1.clone()));
    let rep_b = safe_b.recovery_report.expect("report b");
    assert_eq!(
        rep_b.active_recovery_source,
        I18nVariantActiveRecoverySource::LatestValidHistory
    );
    assert_eq!(rep_b.active_seq, Some(1));
    assert_eq!(rep_b.quarantined_files.len(), 2);
    assert_eq!(store_b.list_quarantined_files().expect("q b").len(), 2);

    // 场景 C: 唯一激活文件与历史均损坏 -> 隔离坏文件后安全降级为空状态
    let temp_c = TempDir::new().expect("tempdir c");
    let store_c = I18nVariantStore::new(temp_c.path());
    store_c.save_snapshot(&snap1).expect("save 1");
    fs::write(store_c.active_snapshot_path(), b"\xff\xfe\xfd").expect("corrupt active");
    fs::write(store_c.history_snapshot_path(1), b"not-valid-ron(((").expect("corrupt hist");

    let safe_c = store_c.load_active_safe().expect("degrade to empty");
    assert_eq!(safe_c.snapshot, None);
    let rep_c = safe_c.recovery_report.expect("report c");
    assert_eq!(
        rep_c.active_recovery_source,
        I18nVariantActiveRecoverySource::DegradedToEmpty
    );
    assert_eq!(rep_c.quarantined_files.len(), 2);
    assert!(!store_c.active_snapshot_path().exists());
}

#[test]
fn cross_input_order_determinism_and_ron_json_into_buffer_reuse_are_byte_identical() {
    let e_a = sample_entry(
        "ui/title.png",
        I18nVariantAssetKind::Texture,
        "en-US",
        "ui/l10n/en-US/title.png",
        base_origin(),
        b"title-en",
        1024,
    );
    let e_b = sample_entry(
        "audio/intro.ogg",
        I18nVariantAssetKind::Audio,
        "zh-Hant-TW",
        "audio/l10n/zh-Hant-TW/intro.ogg",
        mod_origin("mod.voice", 5),
        b"intro-zh",
        4096,
    );
    let e_c = sample_entry(
        "subs/ch1.srt",
        I18nVariantAssetKind::Subtitle,
        "ja-JP",
        "subs/l10n/ja-JP/ch1.srt",
        patch_origin("patch.1", 2),
        b"subs-ja",
        512,
    );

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

    let snap_order_1 = I18nVariantManifestSnapshot::with_metadata(
        7,
        "en-US",
        sample_registered_assets(),
        vec![e_c.clone(), e_a.clone(), e_b.clone()],
        tags_a,
        meta_a,
    )
    .expect("snap 1");

    let snap_order_2 = I18nVariantManifestSnapshot::with_metadata(
        7,
        "en-US",
        sample_registered_assets(),
        vec![e_b, e_c, e_a],
        tags_b,
        meta_b,
    )
    .expect("snap 2");

    assert_eq!(snap_order_1, snap_order_2);
    assert_eq!(
        snap_order_1.catalog_blake3_hex,
        snap_order_2.catalog_blake3_hex
    );
    assert_eq!(
        snap_order_1.content_blake3_hex,
        snap_order_2.content_blake3_hex
    );

    // 规范 LF 结尾 RON 往返 + *_into 脏缓冲复用逐字节一致
    let ron_1 = to_canonical_i18n_variant_snapshot_ron(&snap_order_1).expect("ron 1");
    let ron_2 = snap_order_2.to_canonical_ron().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(ron_1.ends_with('\n'));
    assert!(!ron_1.contains('\r'));

    let mut ron_buf = String::from("dirty-stale-ron-buffer-content\r\n");
    to_canonical_i18n_variant_snapshot_ron_into(&snap_order_1, &mut ron_buf).expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());
    snap_order_2
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into 2");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());

    let parsed_ron_str = parse_i18n_variant_snapshot_ron_str(&ron_1).expect("parse ron str");
    let parsed_ron_bytes =
        parse_i18n_variant_snapshot_ron_bytes(ron_1.as_bytes(), "test.ron").expect("parse bytes");
    assert_eq!(parsed_ron_str, snap_order_1);
    assert_eq!(parsed_ron_bytes, snap_order_1);

    // 规范 LF 结尾 JSON 往返 + *_into 脏缓冲复用逐字节一致
    let json_1 = to_canonical_i18n_variant_snapshot_json(&snap_order_1).expect("json 1");
    let json_2 = snap_order_2.to_canonical_json().expect("json 2");
    assert_eq!(json_1, json_2);
    assert!(json_1.ends_with('\n'));
    assert!(!json_1.contains('\r'));

    let mut json_buf = String::from("{\"stale\": true}\r\n");
    to_canonical_i18n_variant_snapshot_json_into(&snap_order_1, &mut json_buf).expect("json into");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());
    snap_order_2
        .to_canonical_json_into(&mut json_buf)
        .expect("json into 2");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());

    let parsed_json_str = parse_i18n_variant_snapshot_json_str(&json_1).expect("parse json str");
    let parsed_json_bytes = parse_i18n_variant_snapshot_json_bytes(json_1.as_bytes(), "test.json")
        .expect("parse json bytes");
    assert_eq!(parsed_json_str, snap_order_1);
    assert_eq!(parsed_json_bytes, snap_order_1);

    // 安全路径与未知字段拒绝
    assert!(matches!(
        validate_i18n_variant_virtual_path("../escape/title.png"),
        Err(I18nVariantStoreError::InvalidVirtualPath { .. })
    ));
    assert!(matches!(
        validate_i18n_variant_virtual_path("engine/internal/secret.ron"),
        Err(I18nVariantStoreError::ReservedVirtualPath { .. })
    ));
    let bad_json = json_1.replace(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unknown_extra\": 42,",
    );
    assert!(matches!(
        parse_i18n_variant_snapshot_json_str(&bad_json),
        Err(I18nVariantStoreError::JsonCodec { .. })
    ));
}
