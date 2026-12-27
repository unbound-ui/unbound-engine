use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18nFallbackChainDelta, I18nRegisteredAssetDelta, I18nVariantAssetKind,
    I18nVariantConstraintDelta, I18nVariantDeltaAuditStatus, I18nVariantDeltaConstraint,
    I18nVariantDeltaKey, I18nVariantDeltaOpKind, I18nVariantDeltaPatchBuildParams,
    I18nVariantDeltaPatchDiffChangeKind, I18nVariantDeltaPatchFaultInjection,
    I18nVariantDeltaPatchRecoverySource, I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStore,
    I18nVariantDeltaPatchStoreConfig, I18nVariantDeltaPatchStoreError,
    I18nVariantDeltaPlatformTarget, I18nVariantDeltaQualityTier, I18nVariantEntry,
    I18nVariantEntryDelta, I18nVariantLayerTier, I18nVariantManifestSnapshot, I18nVariantOrigin,
    apply_i18n_variant_delta_patch_to_snapshot, diff_i18n_variant_delta_patch_snapshots,
    parse_i18n_variant_delta_patch_json_bytes, parse_i18n_variant_delta_patch_json_str,
    parse_i18n_variant_delta_patch_ron_bytes, parse_i18n_variant_delta_patch_ron_str,
    to_canonical_i18n_variant_delta_patch_json, to_canonical_i18n_variant_delta_patch_json_into,
    to_canonical_i18n_variant_delta_patch_ron, to_canonical_i18n_variant_delta_patch_ron_into,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_entry(
    logical_path: &str,
    kind: I18nVariantAssetKind,
    locale: &str,
    variant_path: &str,
    origin: (&str, I18nVariantLayerTier),
    hex_ch: char,
    byte_size: u64,
) -> I18nVariantEntry {
    I18nVariantEntry::new(
        logical_path,
        kind,
        locale,
        variant_path,
        I18nVariantOrigin::new(origin.0, origin.1, 10).expect("origin"),
        hex64(hex_ch),
        byte_size,
    )
    .expect("entry")
}

fn build_manifest_chain() -> (
    I18nVariantManifestSnapshot,
    I18nVariantManifestSnapshot,
    I18nVariantManifestSnapshot,
) {
    // v1 基线清单
    let mut reg1 = BTreeMap::new();
    reg1.insert(String::from("ui/banner.png"), I18nVariantAssetKind::Texture);
    reg1.insert(String::from("sub/ch1.srt"), I18nVariantAssetKind::Subtitle);
    let e1_banner = make_entry(
        "ui/banner.png",
        I18nVariantAssetKind::Texture,
        "en-US",
        "ui/l10n/en-US/banner.png",
        ("base", I18nVariantLayerTier::Base),
        '1',
        2048,
    );
    let e1_sub = make_entry(
        "sub/ch1.srt",
        I18nVariantAssetKind::Subtitle,
        "en-US",
        "sub/l10n/en-US/ch1.srt",
        ("base", I18nVariantLayerTier::Base),
        '2',
        512,
    );
    let m1 = I18nVariantManifestSnapshot::new(1, "en-US", reg1, vec![e1_banner, e1_sub])
        .expect("manifest v1");

    // v2 目标清单：修改 ui/banner.png@en-US，新增 audio/npc.ogg@ja-JP
    let mut reg2 = m1.registered_assets.clone();
    reg2.insert(String::from("audio/npc.ogg"), I18nVariantAssetKind::Audio);
    let e2_banner = make_entry(
        "ui/banner.png",
        I18nVariantAssetKind::Texture,
        "en-US",
        "ui/l10n/en-US/banner_hd.png",
        ("base", I18nVariantLayerTier::Base),
        '3',
        4096,
    );
    let e2_sub = m1.entries[0].clone();
    let e2_audio = make_entry(
        "audio/npc.ogg",
        I18nVariantAssetKind::Audio,
        "ja-JP",
        "audio/l10n/ja-JP/npc.ogg",
        ("dlc.jp_voice", I18nVariantLayerTier::Dlc(1)),
        '4',
        16384,
    );
    let m2 = I18nVariantManifestSnapshot::new(2, "en-US", reg2, vec![e2_banner, e2_sub, e2_audio])
        .expect("manifest v2");

    // v3 目标清单：在 v2 基础上移除 sub/ch1.srt@en-US 并新增 zh-Hans-CN 字幕
    let mut reg3 = m2.registered_assets.clone();
    reg3.insert(
        String::from("narrative/intro.dlg"),
        I18nVariantAssetKind::Narrative,
    );
    let e3_sub_zh = make_entry(
        "sub/ch1.srt",
        I18nVariantAssetKind::Subtitle,
        "zh-Hans-CN",
        "sub/l10n/zh-Hans-CN/ch1.srt",
        ("mod.cn_loc", I18nVariantLayerTier::Mod(5)),
        '5',
        768,
    );
    let mut entries3: Vec<I18nVariantEntry> = m2
        .entries
        .iter()
        .filter(|e| !(e.logical_path == "sub/ch1.srt" && e.locale_tag == "en-US"))
        .cloned()
        .collect();
    entries3.push(e3_sub_zh);
    let m3 =
        I18nVariantManifestSnapshot::new(3, "zh-Hans-CN", reg3, entries3).expect("manifest v3");

    (m1, m2, m3)
}

fn build_patch_v1_to_v2(
    m1: &I18nVariantManifestSnapshot,
    m2: &I18nVariantManifestSnapshot,
    seq: u64,
    patch_id: &str,
) -> I18nVariantDeltaPatchSnapshot {
    let base_banner = m1
        .entries
        .iter()
        .find(|e| e.logical_path == "ui/banner.png")
        .expect("base banner")
        .clone();
    let target_banner = m2
        .entries
        .iter()
        .find(|e| e.logical_path == "ui/banner.png")
        .expect("target banner")
        .clone();
    let target_audio = m2
        .entries
        .iter()
        .find(|e| e.logical_path == "audio/npc.ogg")
        .expect("target audio")
        .clone();

    let platforms = BTreeSet::from([
        I18nVariantDeltaPlatformTarget::Windows,
        I18nVariantDeltaPlatformTarget::SteamDeck,
    ]);

    I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: 1,
        patch_id: patch_id.to_owned(),
        base_default_locale: m1.default_locale.clone(),
        target_default_locale: m2.default_locale.clone(),
        base_manifest_blake3_hex: m1.catalog_blake3_hex.clone(),
        target_manifest_blake3_hex: m2.catalog_blake3_hex.clone(),
        registered_asset_deltas: vec![
            I18nRegisteredAssetDelta::new(
                "audio/npc.ogg",
                I18nVariantDeltaOpKind::Add,
                None,
                Some(I18nVariantAssetKind::Audio),
            )
            .expect("reg delta"),
        ],
        variant_deltas: vec![
            I18nVariantEntryDelta::new(
                I18nVariantDeltaKey::new("ui/banner.png", "en-US", "base").expect("key"),
                I18nVariantDeltaOpKind::Modify,
                Some(base_banner),
                Some(target_banner),
            )
            .expect("mod delta"),
            I18nVariantEntryDelta::new(
                I18nVariantDeltaKey::new("audio/npc.ogg", "ja-JP", "dlc.jp_voice").expect("key"),
                I18nVariantDeltaOpKind::Add,
                None,
                Some(target_audio),
            )
            .expect("add delta"),
        ],
        fallback_chain_deltas: vec![
            I18nFallbackChainDelta::new(
                "ja-JP",
                I18nVariantDeltaOpKind::Add,
                None,
                Some(vec![String::from("en-US")]),
            )
            .expect("fb delta"),
        ],
        constraint_deltas: vec![
            I18nVariantConstraintDelta::new(
                I18nVariantDeltaKey::new("audio/npc.ogg", "ja-JP", "dlc.jp_voice").expect("key"),
                I18nVariantDeltaOpKind::Add,
                None,
                Some(
                    I18nVariantDeltaConstraint::new(
                        platforms,
                        I18nVariantDeltaQualityTier::Medium,
                        I18nVariantDeltaQualityTier::Ultra,
                        Some(32768),
                    )
                    .expect("constraint"),
                ),
            )
            .expect("constraint delta"),
        ],
        extra_audit_findings: Vec::new(),
        tags: BTreeSet::from([String::from("jp-voice"), String::from("spec-297")]),
        metadata: BTreeMap::from([(String::from("author"), String::from("loc-pipeline"))]),
    })
    .expect("patch v1->v2")
}

fn build_patch_v2_to_v3(
    m2: &I18nVariantManifestSnapshot,
    m3: &I18nVariantManifestSnapshot,
    seq: u64,
    patch_id: &str,
) -> I18nVariantDeltaPatchSnapshot {
    let base_sub = m2
        .entries
        .iter()
        .find(|e| e.logical_path == "sub/ch1.srt" && e.locale_tag == "en-US")
        .expect("base sub")
        .clone();
    let target_sub_zh = m3
        .entries
        .iter()
        .find(|e| e.logical_path == "sub/ch1.srt" && e.locale_tag == "zh-Hans-CN")
        .expect("target sub zh")
        .clone();

    I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: 2,
        patch_id: patch_id.to_owned(),
        base_default_locale: m2.default_locale.clone(),
        target_default_locale: m3.default_locale.clone(),
        base_manifest_blake3_hex: m2.catalog_blake3_hex.clone(),
        target_manifest_blake3_hex: m3.catalog_blake3_hex.clone(),
        registered_asset_deltas: vec![
            I18nRegisteredAssetDelta::new(
                "narrative/intro.dlg",
                I18nVariantDeltaOpKind::Add,
                None,
                Some(I18nVariantAssetKind::Narrative),
            )
            .expect("reg delta"),
        ],
        variant_deltas: vec![
            I18nVariantEntryDelta::new(
                I18nVariantDeltaKey::new("sub/ch1.srt", "en-US", "base").expect("key"),
                I18nVariantDeltaOpKind::Remove,
                Some(base_sub),
                None,
            )
            .expect("rm delta"),
            I18nVariantEntryDelta::new(
                I18nVariantDeltaKey::new("sub/ch1.srt", "zh-Hans-CN", "mod.cn_loc").expect("key"),
                I18nVariantDeltaOpKind::Add,
                None,
                Some(target_sub_zh),
            )
            .expect("add delta"),
        ],
        fallback_chain_deltas: vec![
            I18nFallbackChainDelta::new(
                "zh-Hant-TW",
                I18nVariantDeltaOpKind::Add,
                None,
                Some(vec![String::from("zh-Hans-CN"), String::from("en-US")]),
            )
            .expect("fb delta"),
        ],
        constraint_deltas: Vec::new(),
        extra_audit_findings: Vec::new(),
        tags: BTreeSet::from([String::from("cn-loc")]),
        metadata: BTreeMap::from([(String::from("track"), String::from("persist"))]),
    })
    .expect("patch v2->v3")
}

#[test]
fn end_to_end_save_load_apply_and_lookup() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nVariantDeltaPatchStore::open(temp.path()).expect("open store");
    assert_eq!(store.load_active().expect("empty active"), None);

    let (m1, m2, m3) = build_manifest_chain();
    let p1 = build_patch_v1_to_v2(&m1, &m2, 1, "patch-2026.01");
    let r1 = store.save_snapshot(&p1).expect("save p1");
    assert_eq!(r1.snapshot_seq, 1);
    assert_eq!(r1.patch_id, "patch-2026.01");
    assert!(r1.pruned_sequences.is_empty());

    let loaded_active = store.load_active().expect("load active").expect("some");
    assert_eq!(loaded_active, p1);

    // 增量应用当前激活补丁到 m1，验证与 m2 目录指纹完全一致。
    let applied_m2 = store
        .apply_active_to_manifest_snapshot(&m1, 2)
        .expect("apply active patch");
    assert_eq!(applied_m2.catalog_blake3_hex, m2.catalog_blake3_hex);
    assert_eq!(applied_m2.entries, m2.entries);

    // 保存第二版补丁，并验证按 patch_id 与按 seq 查询一致。
    let p2 = build_patch_v2_to_v3(&m2, &m3, 2, "patch-2026.02");
    store.save_snapshot(&p2).expect("save p2");
    assert_eq!(
        store.load_by_patch_id("patch-2026.01").expect("by id 1"),
        p1
    );
    assert_eq!(
        store.load_by_patch_id("patch-2026.02").expect("by id 2"),
        p2
    );
    assert_eq!(store.load_history_sequence(1).expect("seq 1"), p1);

    let applied_m3 = store
        .apply_active_to_manifest_snapshot(&applied_m2, 3)
        .expect("apply v2->v3");
    assert_eq!(applied_m3.catalog_blake3_hex, m3.catalog_blake3_hex);
    assert_eq!(applied_m3.default_locale, "zh-Hans-CN");

    let history = store.list_history().expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].snapshot_seq, 1);
    assert_eq!(history[1].snapshot_seq, 2);
}

#[test]
fn rejects_conflicts_invalid_patches_and_precondition_drift() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nVariantDeltaPatchStore::open(temp.path()).expect("open");
    let (m1, m2, m3) = build_manifest_chain();

    let p1 = build_patch_v1_to_v2(&m1, &m2, 1, "patch-unique-01");
    store.save_snapshot(&p1).expect("save p1");

    // 1. 非单调序号拒绝
    let non_mono = build_patch_v2_to_v3(&m2, &m3, 1, "patch-unique-02");
    let err = store.save_snapshot(&non_mono).expect_err("non monotonic");
    assert!(matches!(
        err,
        I18nVariantDeltaPatchStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        }
    ));

    // 2. 重复 patch_id 拒绝
    let dup_id = build_patch_v2_to_v3(&m2, &m3, 2, "patch-unique-01");
    let err = store.save_snapshot(&dup_id).expect_err("duplicate id");
    assert!(matches!(
        err,
        I18nVariantDeltaPatchStoreError::DuplicatePatchId {
            existing_sequence: 1,
            ..
        }
    ));

    // 3. 基线摘要漂移（将 v2->v3 补丁错误地应用到 m1）拒绝
    let p2 = build_patch_v2_to_v3(&m2, &m3, 2, "patch-unique-02");
    let drift_err = apply_i18n_variant_delta_patch_to_snapshot(&m1, &p2, 3)
        .expect_err("must reject base manifest digest mismatch");
    assert!(matches!(
        drift_err,
        I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "base_manifest_blake3_hex",
            ..
        }
    ));

    // 4. 约束超限触发 Blocked 预检状态，应用时被阻断
    let oversized_entry = make_entry(
        "audio/npc.ogg",
        I18nVariantAssetKind::Audio,
        "ja-JP",
        "audio/l10n/ja-JP/npc.ogg",
        ("dlc.jp_voice", I18nVariantLayerTier::Dlc(1)),
        '9',
        65536,
    );
    let blocked_patch = I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
        snapshot_seq: 3,
        logical_patch_version: 3,
        patch_id: String::from("patch-oversized"),
        base_default_locale: m1.default_locale.clone(),
        target_default_locale: m2.default_locale.clone(),
        base_manifest_blake3_hex: m1.catalog_blake3_hex.clone(),
        target_manifest_blake3_hex: m2.catalog_blake3_hex.clone(),
        registered_asset_deltas: Vec::new(),
        variant_deltas: vec![
            I18nVariantEntryDelta::new(
                I18nVariantDeltaKey::new("audio/npc.ogg", "ja-JP", "dlc.jp_voice").expect("key"),
                I18nVariantDeltaOpKind::Add,
                None,
                Some(oversized_entry),
            )
            .expect("vd"),
        ],
        fallback_chain_deltas: Vec::new(),
        constraint_deltas: vec![
            I18nVariantConstraintDelta::new(
                I18nVariantDeltaKey::new("audio/npc.ogg", "ja-JP", "dlc.jp_voice").expect("key"),
                I18nVariantDeltaOpKind::Add,
                None,
                Some(
                    I18nVariantDeltaConstraint::new(
                        BTreeSet::from([I18nVariantDeltaPlatformTarget::Mobile]),
                        I18nVariantDeltaQualityTier::Low,
                        I18nVariantDeltaQualityTier::Medium,
                        Some(1024),
                    )
                    .expect("constraint"),
                ),
            )
            .expect("cd"),
        ],
        extra_audit_findings: Vec::new(),
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    })
    .expect("blocked patch builds with audit");
    assert_eq!(
        blocked_patch.preflight_audit.status,
        I18nVariantDeltaAuditStatus::Blocked
    );
    let blocked_err = apply_i18n_variant_delta_patch_to_snapshot(&m1, &blocked_patch, 4)
        .expect_err("blocked patch cannot be applied");
    assert!(matches!(
        blocked_err,
        I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "preflight_audit.status",
            ..
        }
    ));
}

#[test]
fn atomic_fault_injection_and_multi_tier_recovery() {
    let temp = TempDir::new().expect("tempdir");
    let config = I18nVariantDeltaPatchStoreConfig {
        max_history: 4,
        max_quarantine_files: 2,
    };
    let store = I18nVariantDeltaPatchStore::open_with_config(temp.path(), config).expect("open");
    let (m1, m2, m3) = build_manifest_chain();

    let p1 = build_patch_v1_to_v2(&m1, &m2, 1, "patch-r1");
    let p2 = build_patch_v2_to_v3(&m2, &m3, 2, "patch-r2");
    store.save_snapshot(&p1).expect("save p1");

    // 注入替换阶段故障并回滚，不残留 p2 历史
    let err = store
        .save_snapshot_with_fault(
            &p2,
            I18nVariantDeltaPatchFaultInjection::FailDuringReplaceRollback,
        )
        .expect_err("rollback fault");
    assert!(matches!(
        err,
        I18nVariantDeltaPatchStoreError::RolledBack { .. }
    ));
    assert_eq!(
        store.load_active().expect("active intact"),
        Some(p1.clone())
    );
    assert_eq!(store.list_history().expect("history len").len(), 1);

    // 正常保存 p2，随后篡改 active 与 .bak，并放置残留 .tmp，验证从最新历史恢复
    store.save_snapshot(&p2).expect("save p2");
    fs::write(store.active_path(), b"corrupted active ron").expect("corrupt active");
    fs::write(store.active_backup_path(), b"corrupted backup ron").expect("corrupt bak");
    let stray_tmp = store.root_dir().join("orphan.tmp");
    fs::write(&stray_tmp, b"partial").expect("write stray tmp");

    let outcome = store.load_active_safe().expect("safe load");
    assert_eq!(outcome.snapshot, Some(p2));
    let recovery = outcome.recovery.expect("recovery report");
    assert_eq!(
        recovery.source,
        I18nVariantDeltaPatchRecoverySource::HistoryRestored
    );
    assert_eq!(recovery.cleaned_temp_files.len(), 1);
    assert_eq!(recovery.quarantined_files.len(), 2);
    assert!(!stray_tmp.exists());

    // 再次破坏所有有效文件（active + bak + history），验证安全降级为空且隔离区受 max_quarantine_files 裁剪
    fs::write(store.active_path(), b"broken active 2").expect("corrupt active 2");
    let _ = fs::remove_file(store.active_backup_path());
    for entry in fs::read_dir(store.history_dir()).expect("read history") {
        let path = entry.expect("entry").path();
        fs::write(&path, b"broken history").expect("corrupt history");
    }
    let degraded = store.recover().expect("recover degraded");
    assert_eq!(
        degraded.source,
        I18nVariantDeltaPatchRecoverySource::DegradedToEmpty
    );
    assert_eq!(degraded.recovered_summary, None);
    assert!(!degraded.pruned_quarantine_files.is_empty());
    let quarantine_count = fs::read_dir(store.quarantine_dir())
        .expect("read quarantine")
        .count();
    assert!(quarantine_count <= config.max_quarantine_files);
}

#[test]
fn bounded_history_pruning_rollback_and_diff() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nVariantDeltaPatchStore::open_with_config(
        temp.path(),
        I18nVariantDeltaPatchStoreConfig {
            max_history: 3,
            max_quarantine_files: 8,
        },
    )
    .expect("open");
    let (m1, m2, m3) = build_manifest_chain();

    let p1 = build_patch_v1_to_v2(&m1, &m2, 1, "patch-seq-1");
    let p2 = build_patch_v2_to_v3(&m2, &m3, 2, "patch-seq-2");
    let p3 = build_patch_v1_to_v2(&m1, &m2, 3, "patch-seq-3");
    let p4 = build_patch_v2_to_v3(&m2, &m3, 4, "patch-seq-4");

    store.save_snapshot(&p1).expect("save 1");
    store.save_snapshot(&p2).expect("save 2");
    store.save_snapshot(&p3).expect("save 3");
    let r4 = store.save_snapshot(&p4).expect("save 4");
    assert_eq!(r4.pruned_sequences, vec![1]);

    let history = store.list_history().expect("history");
    let seqs: Vec<u64> = history.iter().map(|h| h.snapshot_seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);

    // 对比 seq 3 与 seq 4 差异
    let diff = store.diff_sequences(3, 4).expect("diff 3->4");
    assert!(!diff.is_empty());
    assert!(diff.base_manifest_changed);
    assert!(diff.target_manifest_changed);
    assert!(
        diff.registered_asset_delta_changes
            .iter()
            .any(|c| c.key == "narrative/intro.dlg"
                && c.change == I18nVariantDeltaPatchDiffChangeKind::Added)
    );
    assert_eq!(
        diff,
        diff_i18n_variant_delta_patch_snapshots(&p3, &p4).expect("direct diff")
    );

    // 按 patch_id 回滚至 patch-seq-3
    let rb = store
        .rollback_to_patch_id("patch-seq-3", 5, "patch-rollback-5")
        .expect("rollback");
    assert_eq!(rb.source_sequence, 3);
    assert_eq!(rb.new_sequence, 5);
    assert_eq!(rb.payload_blake3_hex, p3.payload_blake3_hex);
    assert_eq!(rb.pruned_sequences, vec![2]);

    let active = store.load_active().expect("active").expect("some");
    assert_eq!(active.snapshot_seq, 5);
    assert_eq!(active.patch_id, "patch-rollback-5");
    assert_eq!(active.payload_blake3_hex, p3.payload_blake3_hex);
    assert_eq!(
        active
            .metadata
            .get("rollback_from_patch_id")
            .map(String::as_str),
        Some("patch-seq-3")
    );
}

#[test]
fn cross_input_order_determinism_and_codec_tamper_detection() {
    let (m1, m2, _) = build_manifest_chain();
    let p_a = build_patch_v1_to_v2(&m1, &m2, 1, "det-patch");

    // 反转 variant_deltas 输入顺序后构造，必须产出逐字节一致的快照、RON 与 JSON。
    let mut rev_variants = p_a.variant_deltas.clone();
    rev_variants.reverse();
    let p_b = I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
        snapshot_seq: p_a.snapshot_seq,
        logical_patch_version: p_a.logical_patch_version,
        patch_id: p_a.patch_id.clone(),
        base_default_locale: p_a.base_default_locale.clone(),
        target_default_locale: p_a.target_default_locale.clone(),
        base_manifest_blake3_hex: p_a.base_manifest_blake3_hex.clone(),
        target_manifest_blake3_hex: p_a.target_manifest_blake3_hex.clone(),
        registered_asset_deltas: p_a.registered_asset_deltas.clone(),
        variant_deltas: rev_variants,
        fallback_chain_deltas: p_a.fallback_chain_deltas.clone(),
        constraint_deltas: p_a.constraint_deltas.clone(),
        extra_audit_findings: Vec::new(),
        tags: p_a.tags.clone(),
        metadata: p_a.metadata.clone(),
    })
    .expect("p_b");

    assert_eq!(p_a, p_b);
    let ron_a = to_canonical_i18n_variant_delta_patch_ron(&p_a).expect("ron a");
    let ron_b = to_canonical_i18n_variant_delta_patch_ron(&p_b).expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains("\r\n"));

    let mut ron_buf = String::new();
    to_canonical_i18n_variant_delta_patch_ron_into(&p_a, &mut ron_buf).expect("ron into");
    assert_eq!(ron_a, ron_buf);

    // CRLF 容错解析
    let crlf_ron = ron_a.replace('\n', "\r\n");
    let parsed_crlf =
        parse_i18n_variant_delta_patch_ron_bytes(crlf_ron.as_bytes(), "crlf").expect("crlf");
    assert_eq!(parsed_crlf, p_a);

    // JSON 确定性与 *_into 一致性
    let json_a = to_canonical_i18n_variant_delta_patch_json(&p_a).expect("json a");
    let mut json_buf = String::new();
    to_canonical_i18n_variant_delta_patch_json_into(&p_a, &mut json_buf).expect("json into");
    assert_eq!(json_a, json_buf);
    let parsed_json =
        parse_i18n_variant_delta_patch_json_bytes(json_a.as_bytes(), "json").expect("parse json");
    assert_eq!(parsed_json, p_a);

    // 篡改内容后 RON 与 JSON 解析均必须触发 IntegrityMismatch
    let tampered_ron = ron_a.replacen("loc-pipeline", "evil-pipeline", 1);
    let err = parse_i18n_variant_delta_patch_ron_str(&tampered_ron, "tamper_ron")
        .expect_err("tamper ron");
    assert!(matches!(
        err,
        I18nVariantDeltaPatchStoreError::IntegrityMismatch { .. }
    ));

    let tampered_json = json_a.replacen("loc-pipeline", "evil-pipeline", 1);
    let err = parse_i18n_variant_delta_patch_json_str(&tampered_json, "tamper_json")
        .expect_err("tamper json");
    assert!(matches!(
        err,
        I18nVariantDeltaPatchStoreError::IntegrityMismatch { .. }
    ));
}
