use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    NARRATIVE_CHECKPOINT_MAX_LIMIT, NARRATIVE_CHECKPOINT_SCHEMA_VERSION, NarrativeAnchorState,
    NarrativeCheckpointError, NarrativeCheckpointFaultInjection, NarrativeCheckpointRecord,
    NarrativeCheckpointStore, NarrativeCheckpointStoreConfig, OrphanAnchorAuditEntry,
    OrphanAnchorPolicy, parse_narrative_checkpoint_json_bytes, parse_narrative_checkpoint_json_str,
    parse_narrative_checkpoint_ron_bytes, parse_narrative_checkpoint_ron_str,
    to_canonical_narrative_checkpoint_json, to_canonical_narrative_checkpoint_json_into,
    to_canonical_narrative_checkpoint_ron, to_canonical_narrative_checkpoint_ron_into,
    validate_narrative_id,
};

fn hex_digest(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_checkpoint(
    generation: u64,
    sim_tick: u64,
    locale: &str,
    bundle_hex_ch: char,
    policy: OrphanAnchorPolicy,
    anchors: BTreeMap<String, NarrativeAnchorState>,
    audits: Vec<OrphanAnchorAuditEntry>,
) -> NarrativeCheckpointRecord {
    NarrativeCheckpointRecord::new(
        generation,
        sim_tick,
        anchors,
        locale,
        hex_digest(bundle_hex_ch),
        policy,
        audits,
    )
    .expect("valid narrative checkpoint record")
}

#[test]
fn e5_narrative_checkpoint_multi_generation_ring_pruning_and_rollback() {
    let dir = TempDir::new().expect("tempdir");
    let store = NarrativeCheckpointStore::with_config(
        dir.path(),
        NarrativeCheckpointStoreConfig { max_checkpoints: 3 },
    )
    .expect("create store");

    assert!(store.load_latest().expect("empty latest").is_none());
    assert!(store.list_checkpoints().expect("empty list").is_empty());

    // 保存 G1..G5，验证有界环形裁剪（max_checkpoints = 3）
    for generation in 1..=5_u64 {
        let mut anchors = BTreeMap::new();
        anchors.insert(
            String::from("quest:main_story"),
            NarrativeAnchorState::new(
                "graph.act1",
                format!("node.step_{generation}"),
                generation * 2,
            )
            .expect("anchor"),
        );
        anchors.insert(
            String::from("dlg.merchant"),
            NarrativeAnchorState::new("graph.market", "node.greeting", generation).expect("anchor"),
        );
        let locale = match generation {
            1 => "en-US",
            2 => "zh-Hans-CN",
            3 => "ja-JP",
            4 => "de-DE",
            _ => "fr-FR",
        };
        let audits = if generation == 2 {
            vec![
                OrphanAnchorAuditEntry::new(
                    "quest:side_harbor",
                    "graph.harbor",
                    "node.obsolete_dock",
                    Some(String::from("node.harbor_entry")),
                    OrphanAnchorPolicy::FallbackToEntry,
                    "node deleted during live narrative hot reload",
                )
                .expect("audit"),
            ]
        } else {
            Vec::new()
        };
        let rec = make_checkpoint(
            generation,
            generation * 100,
            locale,
            char::from_digit(u32::try_from(generation).expect("small gen"), 16).expect("hex"),
            OrphanAnchorPolicy::FallbackToEntry,
            anchors,
            audits,
        );
        let report = store.save_checkpoint(&rec).expect("save checkpoint");
        assert_eq!(report.saved_generation, generation);
        assert_eq!(
            report.previous_generation,
            if generation == 1 {
                None
            } else {
                Some(generation - 1)
            }
        );
        if generation <= 3 {
            assert!(report.pruned_generations.is_empty());
        } else {
            assert_eq!(report.pruned_generations, vec![generation - 3]);
        }
    }

    // 磁盘上仅保留 [3, 4, 5]
    let list = store.list_checkpoints().expect("list checkpoints");
    let gens: Vec<u64> = list.iter().map(|s| s.generation).collect();
    assert_eq!(gens, vec![3, 4, 5]);
    assert!(store.load_generation(1).expect("pruned g1").is_none());
    assert!(store.load_generation(2).expect("pruned g2").is_none());
    assert!(!store.checkpoint_path(1).exists());
    assert!(!store.checkpoint_path(2).exists());

    // 查询指定世代 G3 与最新世代 G5
    let g3 = store
        .load_generation(3)
        .expect("load g3")
        .expect("g3 exists");
    assert_eq!(g3.active_locale, "ja-JP");
    assert_eq!(g3.sim_tick, 300);

    let latest = store.load_latest().expect("load latest").expect("latest");
    assert_eq!(latest.generation, 5);
    assert_eq!(latest.active_locale, "fr-FR");

    // 按世代号回滚至 G3 -> 生成新世代 G6，裁剪 G3 后保留 [4, 5, 6]
    let rb = store.rollback_to_generation(3).expect("rollback to g3");
    assert_eq!(rb.previous_generation, 5);
    assert_eq!(rb.restored_from_generation, 3);
    assert_eq!(rb.new_generation, 6);
    assert_eq!(rb.pruned_generations, vec![3]);
    assert_eq!(rb.record.sim_tick, 300);
    assert_eq!(rb.record.active_locale, "ja-JP");
    assert_eq!(rb.record.active_anchors, g3.active_anchors);

    let after_rb = store
        .load_latest()
        .expect("load latest after rb")
        .expect("latest exists");
    assert_eq!(after_rb, rb.record);

    // 拒绝非单调世代覆盖（proposed <= 6）
    let stale = make_checkpoint(
        6,
        600,
        "en-US",
        'a',
        OrphanAnchorPolicy::FailHard,
        BTreeMap::new(),
        Vec::new(),
    );
    let err = store
        .save_checkpoint(&stale)
        .expect_err("must reject non-monotonic generation");
    assert!(matches!(
        err,
        NarrativeCheckpointError::NonMonotonicGeneration {
            current: 6,
            proposed: 6
        }
    ));

    // 拒绝非法 max_checkpoints 配置
    assert!(matches!(
        NarrativeCheckpointStore::with_config(
            dir.path(),
            NarrativeCheckpointStoreConfig { max_checkpoints: 0 }
        ),
        Err(NarrativeCheckpointError::InvalidMaxCheckpoints { .. })
    ));
    assert!(matches!(
        NarrativeCheckpointStore::with_config(
            dir.path(),
            NarrativeCheckpointStoreConfig {
                max_checkpoints: NARRATIVE_CHECKPOINT_MAX_LIMIT + 1
            }
        ),
        Err(NarrativeCheckpointError::InvalidMaxCheckpoints { .. })
    ));
}

#[test]
fn e5_narrative_checkpoint_fault_injection_rollback_and_idempotent_recovery() {
    let dir = TempDir::new().expect("tempdir");
    let store = NarrativeCheckpointStore::new(dir.path());

    let mut anchors_g1 = BTreeMap::new();
    anchors_g1.insert(
        String::from("dlg.captain"),
        NarrativeAnchorState::new("graph.ship", "node.helm", 3).expect("anchor"),
    );
    let g1 = make_checkpoint(
        1,
        120,
        "en-US",
        '1',
        OrphanAnchorPolicy::FallbackToLastSafe,
        anchors_g1,
        Vec::new(),
    );
    store.save_checkpoint(&g1).expect("save g1");

    let mut anchors_g2 = BTreeMap::new();
    anchors_g2.insert(
        String::from("dlg.captain"),
        NarrativeAnchorState::new("graph.ship", "node.storm_bridge", 4).expect("anchor"),
    );
    let g2 = make_checkpoint(
        2,
        240,
        "zh-Hans-CN",
        '2',
        OrphanAnchorPolicy::FallbackToEntry,
        anchors_g2,
        Vec::new(),
    );

    // 1. 写检查点前失败与替换中回滚：原 G1 与索引 100% 不受影响
    for fault in [
        NarrativeCheckpointFaultInjection::FailBeforeCheckpointReplace,
        NarrativeCheckpointFaultInjection::FailDuringCheckpointReplaceRollback,
        NarrativeCheckpointFaultInjection::FailBeforeIndexReplace,
        NarrativeCheckpointFaultInjection::FailDuringIndexReplaceRollback,
    ] {
        let err = store
            .save_checkpoint_with_fault(&g2, fault)
            .expect_err("injected fault must roll back");
        assert!(matches!(err, NarrativeCheckpointError::RolledBack { .. }));
        assert_eq!(
            store.load_latest().expect("latest").expect("some"),
            g1,
            "G1 must remain intact after {fault:?}"
        );
        assert!(
            !store.checkpoint_path(2).exists(),
            "uncommitted G2 file must be cleaned up after {fault:?}"
        );
    }

    // 2. 模拟检查点文件半写崩溃，执行 recover() 后收敛为干净 G1
    let cp_crash = store
        .save_checkpoint_with_fault(
            &g2,
            NarrativeCheckpointFaultInjection::SimulateCheckpointHalfWriteCrash,
        )
        .expect_err("simulated checkpoint crash");
    assert!(matches!(
        cp_crash,
        NarrativeCheckpointError::CrashSimulated { .. }
    ));

    let rec_a = store.recover().expect("recover after checkpoint crash");
    assert!(!rec_a.removed_temp_files.is_empty());
    assert!(!rec_a.removed_corrupted_or_orphaned_files.is_empty());
    assert_eq!(store.load_latest().expect("latest").expect("some"), g1);

    // 幂等性验证：二次 recover() 必须零动作
    let rec_a_idem = store.recover().expect("second recover must be clean");
    assert!(rec_a_idem.is_clean());

    // 3. 模拟索引文件半写崩溃（此时 G2 已写入但索引半写损坏且存在 .bak）
    let idx_crash = store
        .save_checkpoint_with_fault(
            &g2,
            NarrativeCheckpointFaultInjection::SimulateIndexHalfWriteCrash,
        )
        .expect_err("simulated index crash");
    assert!(matches!(
        idx_crash,
        NarrativeCheckpointError::CrashSimulated { .. }
    ));
    // 崩溃态直接读索引应失败
    assert!(store.load_index().is_err());

    // recover() 从 .bak 恢复索引，并自动清理未提交的孤立 G2 检查点文件
    let rec_b = store.recover().expect("recover after index crash");
    assert!(rec_b.index_restored);
    assert!(!rec_b.removed_temp_files.is_empty());
    assert!(!rec_b.removed_corrupted_or_orphaned_files.is_empty());
    assert!(!store.checkpoint_path(2).exists());
    assert_eq!(store.load_latest().expect("latest").expect("some"), g1);

    let rec_b_idem = store
        .recover()
        .expect("idempotent recover after index crash");
    assert!(rec_b_idem.is_clean());

    // 恢复后可以正常继续保存 G2
    store.save_checkpoint(&g2).expect("save g2 after recovery");
    assert_eq!(store.load_latest().expect("latest").expect("some"), g2);
}

#[test]
fn e5_narrative_checkpoint_rejects_tampering_invalid_ids_and_unknown_fields() {
    // 非法 ID（空串、路径穿越、控制字符）
    for bad_id in ["", "   ", "../secret", "a/b", "a\\b", "node\0id", "bad id"] {
        assert!(matches!(
            validate_narrative_id("test_id", bad_id),
            Err(NarrativeCheckpointError::InvalidIdentifier { .. })
        ));
    }

    let mut anchors = BTreeMap::new();
    anchors.insert(
        String::from("quest:alpha"),
        NarrativeAnchorState::new("graph.alpha", "node.start", 1).expect("anchor"),
    );
    let rec = make_checkpoint(
        1,
        50,
        "en-US",
        'c',
        OrphanAnchorPolicy::DeferUntilReload,
        anchors,
        Vec::new(),
    );

    // 1. RON 篡改检测
    let ron_text = to_canonical_narrative_checkpoint_ron(&rec).expect("ron");
    let tampered_ron = ron_text.replace("sim_tick: 50,", "sim_tick: 51,");
    assert_ne!(ron_text, tampered_ron);
    let err = parse_narrative_checkpoint_ron_str(&tampered_ron, "tampered_ron")
        .expect_err("tampered RON must fail");
    assert!(matches!(
        err,
        NarrativeCheckpointError::IntegrityMismatch { .. }
    ));

    // 2. RON 未知字段拒绝
    let unknown_field_ron = ron_text.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_field: 42,",
        1,
    );
    let err = parse_narrative_checkpoint_ron_str(&unknown_field_ron, "unknown_ron")
        .expect_err("unknown field in RON must fail");
    assert!(matches!(err, NarrativeCheckpointError::RonCodec { .. }));

    // 3. JSON 篡改检测与未知字段拒绝
    let json_text = to_canonical_narrative_checkpoint_json(&rec).expect("json");
    let tampered_json = json_text.replace("\"sim_tick\": 50,", "\"sim_tick\": 99,");
    let err = parse_narrative_checkpoint_json_str(&tampered_json, "tampered_json")
        .expect_err("tampered JSON must fail");
    assert!(matches!(
        err,
        NarrativeCheckpointError::IntegrityMismatch { .. }
    ));

    let unknown_field_json = json_text.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"rogue_field\": true,",
        1,
    );
    let err = parse_narrative_checkpoint_json_str(&unknown_field_json, "unknown_json")
        .expect_err("unknown field in JSON must fail");
    assert!(matches!(err, NarrativeCheckpointError::JsonCodec { .. }));

    // 4. 磁盘文件篡改后，store.load_latest() 必须拒绝
    let dir = TempDir::new().expect("tempdir");
    let store = NarrativeCheckpointStore::new(dir.path());
    store.save_checkpoint(&rec).expect("save rec");
    let cp_path = store.checkpoint_path(1);
    let raw = fs::read_to_string(&cp_path).expect("read disk checkpoint");
    fs::write(&cp_path, raw.replace("sim_tick: 50,", "sim_tick: 777,")).expect("tamper disk");
    let err = store
        .load_latest()
        .expect_err("disk tamper must be rejected");
    assert!(matches!(
        err,
        NarrativeCheckpointError::IntegrityMismatch { .. }
    ));
}

#[test]
fn e5_narrative_checkpoint_ron_json_determinism_across_input_order_and_reused_buffers() {
    // 构造两组内容语义完全一致、但插入顺序相反的输入数据
    let mut anchors_a = BTreeMap::new();
    anchors_a.insert(
        String::from("quest:z_final"),
        NarrativeAnchorState::new("graph.z", "node.boss", 7).expect("anchor"),
    );
    anchors_a.insert(
        String::from("dlg.a_intro"),
        NarrativeAnchorState::new("graph.a", "node.hello", 1).expect("anchor"),
    );

    let mut anchors_b = BTreeMap::new();
    anchors_b.insert(
        String::from("dlg.a_intro"),
        NarrativeAnchorState::new("graph.a", "node.hello", 1).expect("anchor"),
    );
    anchors_b.insert(
        String::from("quest:z_final"),
        NarrativeAnchorState::new("graph.z", "node.boss", 7).expect("anchor"),
    );

    let audit_1 = OrphanAnchorAuditEntry::new(
        "dlg.a_intro",
        "graph.a",
        "node.old_a",
        Some(String::from("node.hello")),
        OrphanAnchorPolicy::FallbackToEntry,
        "reanchored a",
    )
    .expect("audit 1");
    let audit_2 = OrphanAnchorAuditEntry::new(
        "quest:z_final",
        "graph.z",
        "node.old_z",
        None,
        OrphanAnchorPolicy::DeferUntilReload,
        "deferred z",
    )
    .expect("audit 2");

    let mut tags_a = BTreeSet::new();
    tags_a.insert(String::from("hot_reload:v2"));
    tags_a.insert(String::from("act/1"));

    let mut tags_b = BTreeSet::new();
    tags_b.insert(String::from("act/1"));
    tags_b.insert(String::from("hot_reload:v2"));

    let mut meta_a = BTreeMap::new();
    meta_a.insert(String::from("z_key"), String::from("val_z"));
    meta_a.insert(String::from("a_key"), String::from("val_a"));

    let mut meta_b = BTreeMap::new();
    meta_b.insert(String::from("a_key"), String::from("val_a"));
    meta_b.insert(String::from("z_key"), String::from("val_z"));

    let rec_a = NarrativeCheckpointRecord::with_metadata(
        1,
        888,
        anchors_a,
        "zh-hans-cn",
        hex_digest('f'),
        OrphanAnchorPolicy::FallbackToEntry,
        vec![audit_2.clone(), audit_1.clone()],
        tags_a,
        meta_a,
    )
    .expect("rec_a");
    let rec_b = NarrativeCheckpointRecord::with_metadata(
        1,
        888,
        anchors_b,
        "zh-Hans-CN",
        hex_digest('f'),
        OrphanAnchorPolicy::FallbackToEntry,
        vec![audit_1, audit_2],
        tags_b,
        meta_b,
    )
    .expect("rec_b");

    assert_eq!(rec_a.schema_version, NARRATIVE_CHECKPOINT_SCHEMA_VERSION);
    assert_eq!(rec_a, rec_b);
    assert_eq!(rec_a.content_blake3_hex, rec_b.content_blake3_hex);

    // RON 跨输入顺序 + 脏缓冲复用逐字节一致
    let ron_a = to_canonical_narrative_checkpoint_ron(&rec_a).expect("ron_a");
    let ron_b = to_canonical_narrative_checkpoint_ron(&rec_b).expect("ron_b");
    assert_eq!(ron_a.as_bytes(), ron_b.as_bytes());
    assert!(!ron_a.contains('\r'));

    let mut ron_buf = String::from("PREEXISTING_GARBAGE_RON_CONTENT_!@#$%");
    to_canonical_narrative_checkpoint_ron_into(&rec_a, &mut ron_buf).expect("ron_into");
    assert_eq!(ron_buf.as_bytes(), ron_a.as_bytes());
    let parsed_ron =
        parse_narrative_checkpoint_ron_bytes(ron_buf.as_bytes(), "ron_rt").expect("parse ron");
    assert_eq!(parsed_ron, rec_a);

    // JSON 跨输入顺序 + 脏缓冲复用逐字节一致
    let json_a = to_canonical_narrative_checkpoint_json(&rec_a).expect("json_a");
    let json_b = to_canonical_narrative_checkpoint_json(&rec_b).expect("json_b");
    assert_eq!(json_a.as_bytes(), json_b.as_bytes());
    assert!(!json_a.contains('\r'));

    let mut json_buf = String::from("PREEXISTING_GARBAGE_JSON_CONTENT_!@#$%");
    to_canonical_narrative_checkpoint_json_into(&rec_a, &mut json_buf).expect("json_into");
    assert_eq!(json_buf.as_bytes(), json_a.as_bytes());
    let parsed_json =
        parse_narrative_checkpoint_json_bytes(json_buf.as_bytes(), "json_rt").expect("parse json");
    assert_eq!(parsed_json, rec_a);
}
