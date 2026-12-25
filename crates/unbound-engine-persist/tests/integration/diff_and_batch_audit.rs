//! 确定性规范化 RON 结构差分/补丁与批量槽位迁移预演审计集成测试。

use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, MigrationRegistry, PayloadEncoding, PersistDiffKind, PersistError, ReadSource,
    SaveCodec, SaveSlotStore, SchemaMigrator, SlotAuditStatus, SlotPreview, apply_ron_patch,
    apply_serialized_patch, audit_envelopes_dry_run, audit_slot_directory,
    audit_slot_directory_with_codec, compute_content_digest, diff_ron_bytes, diff_ron_str,
    diff_serialized, encode_envelope,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NestedStats {
    hp: u32,
    level: u32,
    attributes: BTreeMap<String, i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotState {
    tick: u64,
    region: String,
    stats: NestedStats,
    inventory: Vec<String>,
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditSaveV1 {
    counter: u32,
    tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditSaveV2 {
    counter: u64,
    tag: String,
    migrated_v2: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditSaveV3 {
    counter: u64,
    tag: String,
    migrated_v2: bool,
    epoch: u32,
}

fn make_preview(label: &str) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("suite"), String::from("batch_audit"));
    SlotPreview {
        label: String::from(label),
        playtime_ticks: 600,
        saved_epoch_secs: 0,
        tags,
    }
}

fn build_v3_codec() -> SaveCodec<AuditSaveV3> {
    let mut codec =
        SaveCodec::<AuditSaveV3>::new(3, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);
    codec
        .migrations_mut()
        .register_typed_named::<AuditSaveV1, AuditSaveV2, _>(1, "v1_to_v2_widen_counter", |old| {
            Ok(AuditSaveV2 {
                counter: u64::from(old.counter),
                tag: old.tag,
                migrated_v2: true,
            })
        })
        .register_typed_named::<AuditSaveV2, AuditSaveV3, _>(2, "v2_to_v3_add_epoch", |old| {
            Ok(AuditSaveV3 {
                counter: old.counter,
                tag: old.tag,
                migrated_v2: old.migrated_v2,
                epoch: 3,
            })
        });
    codec
}

#[test]
fn nested_structural_diff_total_order_and_patch_roundtrip() {
    let mut base_attrs = BTreeMap::new();
    base_attrs.insert(String::from("agi"), 12);
    base_attrs.insert(String::from("str"), 15);
    base_attrs.insert(String::from("old_stat"), 1);

    let mut base_meta = BTreeMap::new();
    base_meta.insert(String::from("author.name"), String::from("alice"));
    base_meta.insert(String::from("zone"), String::from("north"));

    let base = SnapshotState {
        tick: 100,
        region: String::from("sector_a"),
        stats: NestedStats {
            hp: 100,
            level: 5,
            attributes: base_attrs,
        },
        inventory: (0..10).map(|i| format!("item_{i:02}")).collect(),
        metadata: base_meta,
    };

    let mut target_attrs = BTreeMap::new();
    target_attrs.insert(String::from("agi"), 12);
    target_attrs.insert(String::from("str"), 18);
    target_attrs.insert(String::from("vit"), 20);

    let mut target_meta = BTreeMap::new();
    target_meta.insert(String::from("author.name"), String::from("bob"));
    target_meta.insert(String::from("zone"), String::from("north"));
    target_meta.insert(String::from("weather.code"), String::from("clear"));

    let mut target_inv: Vec<String> = (0..12).map(|i| format!("item_{i:02}")).collect();
    target_inv[1] = String::from("item_01_upgraded");

    let target = SnapshotState {
        tick: 125,
        region: String::from("sector_a"),
        stats: NestedStats {
            hp: 80,
            level: 5,
            attributes: target_attrs,
        },
        inventory: target_inv,
        metadata: target_meta,
    };

    let Ok(report) = diff_serialized(&base, &target) else {
        panic!("diff_serialized failed");
    };

    assert!(!report.is_empty());
    assert_eq!(report.added_count, 4);
    assert_eq!(report.removed_count, 1);
    assert_eq!(report.modified_count, 5);
    assert_eq!(report.len(), 10);

    // 验证所有键路径严格按字典序升序排列（全序确定性）。
    let paths: Vec<&str> = report
        .ordered_entries()
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    let mut sorted_paths = paths.clone();
    sorted_paths.sort_unstable();
    assert_eq!(paths, sorted_paths);

    assert_eq!(
        report.entries.get("stats.hp").map(|e| e.kind),
        Some(PersistDiffKind::Modified)
    );
    assert_eq!(
        report
            .entries
            .get("stats.attributes.old_stat")
            .map(|e| e.kind),
        Some(PersistDiffKind::Removed)
    );
    assert_eq!(
        report.entries.get("stats.attributes.vit").map(|e| e.kind),
        Some(PersistDiffKind::Added)
    );
    assert_eq!(
        report.entries.get("inventory[10]").map(|e| e.kind),
        Some(PersistDiffKind::Added)
    );
    assert_eq!(
        report.entries.get("inventory[11]").map(|e| e.kind),
        Some(PersistDiffKind::Added)
    );

    // 验证可读诊断汇总仅使用 LF 换行且包含关键统计。
    let summary = report.diagnostic_summary();
    assert!(!summary.contains("\r\n"));
    assert!(summary.contains("total=10 (added=4, removed=1, modified=5)"));
    assert!(summary.contains("stats.hp"));

    // 验证强类型补丁往返还原与反向收缩补丁均准确无误。
    let Ok(rebuilt_target) = apply_serialized_patch(&base, &report) else {
        panic!("apply_serialized_patch forward failed");
    };
    assert_eq!(rebuilt_target, target);

    let Ok(reverse_report) = diff_serialized(&target, &base) else {
        panic!("reverse diff_serialized failed");
    };
    let Ok(rebuilt_base) = apply_serialized_patch(&target, &reverse_report) else {
        panic!("apply_serialized_patch reverse failed");
    };
    assert_eq!(rebuilt_base, base);

    // 验证过期基线应用补丁时返回结构化冲突错误且零 panic。
    let mut stale = base;
    stale.tick = 999;
    let conflict = apply_serialized_patch(&stale, &report);
    assert!(matches!(
        conflict,
        Err(PersistError::SnapshotDiffConflict { .. })
    ));
}

#[test]
fn isomorphic_key_order_crlf_and_comments_produce_zero_false_positive_diff() {
    let unix_ron = "(\n    meta: {\n        \"a\": 1,\n        \"b\": 2,\n    },\n    nested: (\n        alpha: \"ok\",\n        beta: [10, 20, 30],\n    ),\n    tick: 77,\n)\n";
    let windows_reordered_ron = "// leading comment\r\n(\r\n  tick: 77,\r\n  nested: (/* nested /* block */ comment */ beta: [10, 20, 30], alpha: \"ok\"),\r\n  meta: { \"b\": 2, \"a\": 1 },\r\n)\r\n";

    let Ok(str_report) = diff_ron_str(unix_ron, windows_reordered_ron) else {
        panic!("diff_ron_str failed on isomorphic RON");
    };
    assert!(str_report.is_empty());
    assert_eq!(str_report.added_count, 0);
    assert_eq!(str_report.removed_count, 0);
    assert_eq!(str_report.modified_count, 0);
    assert_eq!(str_report.base_digest, str_report.target_digest);

    let Ok(bytes_report) = diff_ron_bytes(unix_ron.as_bytes(), windows_reordered_ron.as_bytes())
    else {
        panic!("diff_ron_bytes failed on isomorphic RON");
    };
    assert_eq!(str_report, bytes_report);
}

#[test]
fn malformed_ron_inputs_fail_without_panic() {
    let invalid_utf8 = &[0xff_u8, 0xfe, 0x00, 0x01];
    assert!(matches!(
        diff_ron_bytes(invalid_utf8, b"(a: 1)"),
        Err(PersistError::InvalidUtf8 { .. })
    ));

    assert!(matches!(
        diff_ron_str("(ratio: NaN)", "(ratio: 1.0)"),
        Err(PersistError::NonFiniteFloat { .. })
    ));
    assert!(matches!(
        diff_ron_str("(ratio: 1.0)", "(ratio: -inf)"),
        Err(PersistError::NonFiniteFloat { .. })
    ));

    let deep_ron = format!("{}{}", "(".repeat(200), ")".repeat(200));
    assert!(matches!(
        diff_ron_str(&deep_ron, "(a: 1)"),
        Err(PersistError::NestingDepthExceeded { .. })
    ));

    assert!(matches!(
        diff_ron_str("(broken: [1, 2", "(broken: [1, 2])"),
        Err(PersistError::RonDecode { .. })
    ));
}

#[test]
fn batch_slot_directory_audit_mixed_health_migration_incompatible_and_corrupted() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let saves_dir = temp_dir.path().join("saves");
    let store = SaveSlotStore::new(&saves_dir);

    let v1_codec = SaveCodec::<AuditSaveV1>::new(1, PayloadEncoding::Ron, ChecksumKind::Crc32);
    let v2_codec =
        SaveCodec::<AuditSaveV2>::new(2, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);
    let v3_codec = build_v3_codec();

    // 1. 最新健康槽位（v3）。
    let healthy_v3 = AuditSaveV3 {
        counter: 300,
        tag: String::from("healthy"),
        migrated_v2: true,
        epoch: 3,
    };
    assert!(
        store
            .write_save(
                "slot_a_healthy",
                &v3_codec,
                &healthy_v3,
                &make_preview("healthy")
            )
            .is_ok()
    );

    // 2. 待多跳迁移槽位（v1 -> v2 -> v3，Dev RON）。
    let legacy_v1 = AuditSaveV1 {
        counter: 10,
        tag: String::from("legacy_v1"),
    };
    assert!(
        store
            .write_save(
                "slot_b_migratable_v1",
                &v1_codec,
                &legacy_v1,
                &make_preview("legacy_v1")
            )
            .is_ok()
    );

    // 3. 主档损坏但 .bak 完好可恢复且待迁移（v2 -> v3）。
    let legacy_v2 = AuditSaveV2 {
        counter: 20,
        tag: String::from("backup_v2"),
        migrated_v2: true,
    };
    assert!(
        store
            .write_save(
                "slot_c_backup_recovered",
                &v2_codec,
                &legacy_v2,
                &make_preview("backup_v2")
            )
            .is_ok()
    );
    // 二次写入触发 v2 晋升为 .bak，再破坏主档。
    assert!(
        store
            .write_save(
                "slot_c_backup_recovered",
                &v3_codec,
                &healthy_v3,
                &make_preview("primary_v3")
            )
            .is_ok()
    );
    let Ok(slot_c_primary) = store.primary_path("slot_c_backup_recovered") else {
        panic!("slot_c primary path failed");
    };
    assert!(fs::write(&slot_c_primary, b"corrupted_truncated_primary").is_ok());

    // 4. 未来不兼容版本号槽位（v99）。
    let Ok(future_env) = encode_envelope(
        99,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
        &make_preview("future_v99"),
        b"(counter: 99)",
    ) else {
        panic!("encode future_v99 failed");
    };
    assert!(fs::write(saves_dir.join("slot_d_future_v99.ubnd"), &future_env).is_ok());

    // 5. 缺失迁移链的不兼容历史版本槽位（v0，无 v0 -> v1 迁移钩子）。
    let Ok(missing_chain_env) = encode_envelope(
        0,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
        &make_preview("missing_v0"),
        b"(counter: 0)",
    ) else {
        panic!("encode missing_v0 failed");
    };
    assert!(fs::write(saves_dir.join("slot_e_missing_v0.ubnd"), &missing_chain_env).is_ok());

    // 6. 单侧损坏（截断垃圾字节，无 .bak）。
    assert!(fs::write(saves_dir.join("slot_f_corrupted.ubnd"), b"UBND\x01\x00bad").is_ok());

    // 7. 双侧损坏（篡改主档 + OOM 长度炸弹 .bak）。
    let Ok(mut tampered_primary) = v3_codec.encode(&healthy_v3, &make_preview("tampered")) else {
        panic!("encode tampered failed");
    };
    let mid = tampered_primary.len() / 2;
    tampered_primary[mid] ^= 0xff;
    let mut oom_bak = tampered_primary.clone();
    oom_bak[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(
        fs::write(
            saves_dir.join("slot_g_corrupted_both.ubnd"),
            &tampered_primary
        )
        .is_ok()
    );
    assert!(fs::write(saves_dir.join("slot_g_corrupted_both.ubnd.bak"), &oom_bak).is_ok());

    // 8. 空文件 0 字节槽位与杂项非存档文件。
    assert!(fs::write(saves_dir.join("slot_h_empty.ubnd"), b"").is_ok());
    assert!(fs::write(saves_dir.join("README.txt"), b"ignore me").is_ok());

    let Ok(report) = audit_slot_directory_with_codec(&saves_dir, &v3_codec) else {
        panic!("audit_slot_directory_with_codec failed");
    };

    assert_eq!(report.target_version, 3);
    assert_eq!(report.total_slots, 8);
    assert_eq!(report.up_to_date_count, 1);
    assert_eq!(report.needs_migration_count, 2);
    assert_eq!(report.incompatible_version_count, 2);
    assert_eq!(report.corrupted_count, 3);
    assert_eq!(report.recovered_via_backup_count, 1);
    assert!(!report.is_all_migratable());
    assert!(report.has_pending_migrations());

    // 校验各槽位状态分类与回退来源。
    assert!(matches!(
        report.entries.get("slot_a_healthy").map(|e| &e.status),
        Some(SlotAuditStatus::UpToDate)
    ));
    assert!(matches!(
        report
            .entries
            .get("slot_b_migratable_v1")
            .map(|e| &e.status),
        Some(SlotAuditStatus::NeedsMigration {
            from_version: 1,
            target_version: 3,
            hop_count: 2,
            ..
        })
    ));
    let Some(slot_c) = report.entries.get("slot_c_backup_recovered") else {
        panic!("missing slot_c_backup_recovered");
    };
    assert!(slot_c.recovered_via_backup);
    assert_eq!(slot_c.active_source, Some(ReadSource::BackupFallback));
    assert!(matches!(
        slot_c.status,
        SlotAuditStatus::NeedsMigration {
            from_version: 2,
            target_version: 3,
            hop_count: 1,
            ..
        }
    ));
    assert!(matches!(
        report.entries.get("slot_d_future_v99").map(|e| &e.status),
        Some(SlotAuditStatus::IncompatibleVersion {
            found_version: 99,
            target_version: 3,
            ..
        })
    ));
    assert!(matches!(
        report.entries.get("slot_e_missing_v0").map(|e| &e.status),
        Some(SlotAuditStatus::IncompatibleVersion {
            found_version: 0,
            target_version: 3,
            ..
        })
    ));
    assert!(matches!(
        report.entries.get("slot_f_corrupted").map(|e| &e.status),
        Some(SlotAuditStatus::Corrupted {
            backup_error: None,
            ..
        })
    ));
    assert!(matches!(
        report
            .entries
            .get("slot_g_corrupted_both")
            .map(|e| &e.status),
        Some(SlotAuditStatus::Corrupted {
            backup_error: Some(_),
            ..
        })
    ));
    assert!(matches!(
        report.entries.get("slot_h_empty").map(|e| &e.status),
        Some(SlotAuditStatus::Corrupted { .. })
    ));

    // 不存在的目录应返回空报告且零 panic。
    let empty_registry = MigrationRegistry::new();
    let migrator = SchemaMigrator::new(&empty_registry, 3);
    let Ok(missing_dir_report) =
        audit_slot_directory(&temp_dir.path().join("does_not_exist"), &migrator)
    else {
        panic!("audit on non-existent dir must return empty report");
    };
    assert_eq!(missing_dir_report.total_slots, 0);
    assert!(missing_dir_report.is_all_migratable());
}

#[test]
fn dual_run_byte_identical_blake3_consistency_for_diff_and_batch_audit() {
    let base_ron = "(\n    a: 1,\n    b: [10, 20],\n    nested: (x: true, y: \"old\"),\n)\n";
    let target_ron = "(\n    nested: (y: \"new\", z: 99),\n    a: 1,\n    b: [10, 25, 30],\n)\n";

    let Ok(diff_a) = diff_ron_str(base_ron, target_ron) else {
        panic!("diff run A failed");
    };
    let Ok(diff_b) = diff_ron_str(base_ron, target_ron) else {
        panic!("diff run B failed");
    };
    assert_eq!(diff_a, diff_b);
    assert_eq!(diff_a.report_digest, diff_b.report_digest);
    assert_eq!(diff_a.diagnostic_summary(), diff_b.diagnostic_summary());

    let Ok(diff_ron_a) = diff_a.canonical_ron() else {
        panic!("diff canonical_ron A failed");
    };
    let Ok(diff_ron_b) = diff_b.canonical_ron() else {
        panic!("diff canonical_ron B failed");
    };
    assert_eq!(diff_ron_a.as_bytes(), diff_ron_b.as_bytes());
    assert_eq!(diff_ron_a.digest, diff_ron_b.digest);
    assert_eq!(
        diff_ron_a.digest,
        compute_content_digest(diff_ron_a.as_bytes())
    );

    let Ok(patch_a) = apply_ron_patch(base_ron, &diff_a) else {
        panic!("patch run A failed");
    };
    let Ok(patch_b) = apply_ron_patch(base_ron, &diff_b) else {
        panic!("patch run B failed");
    };
    assert_eq!(patch_a.as_bytes(), patch_b.as_bytes());
    assert_eq!(patch_a.digest, patch_b.digest);

    // 双跑批量内存 dry_run 审计与目录审计逐字节 BLAKE3 一致性验证。
    let v1_codec = SaveCodec::<AuditSaveV1>::new(1, PayloadEncoding::Ron, ChecksumKind::Crc32);
    let v3_codec = build_v3_codec();
    let Ok(v1_bytes) = v1_codec.encode(
        &AuditSaveV1 {
            counter: 7,
            tag: String::from("dual"),
        },
        &make_preview("dual_v1"),
    ) else {
        panic!("encode v1 failed");
    };
    let Ok(v3_bytes) = v3_codec.encode(
        &AuditSaveV3 {
            counter: 7,
            tag: String::from("dual"),
            migrated_v2: true,
            epoch: 3,
        },
        &make_preview("dual_v3"),
    ) else {
        panic!("encode v3 failed");
    };

    let mut envelopes = BTreeMap::new();
    envelopes.insert(String::from("slot_01_v1"), v1_bytes);
    envelopes.insert(String::from("slot_02_v3"), v3_bytes);
    envelopes.insert(String::from("slot_03_bad"), b"not_an_envelope".to_vec());

    let migrator = v3_codec.migrator();
    let Ok(audit_a) = audit_envelopes_dry_run(&envelopes, &migrator) else {
        panic!("audit run A failed");
    };
    let Ok(audit_b) = audit_envelopes_dry_run(&envelopes, &migrator) else {
        panic!("audit run B failed");
    };
    assert_eq!(audit_a, audit_b);
    assert_eq!(audit_a.report_digest, audit_b.report_digest);
    assert_eq!(audit_a.diagnostic_summary(), audit_b.diagnostic_summary());

    let Ok(audit_ron_a) = audit_a.canonical_ron() else {
        panic!("audit canonical_ron A failed");
    };
    let Ok(audit_ron_b) = audit_b.canonical_ron() else {
        panic!("audit canonical_ron B failed");
    };
    assert_eq!(audit_ron_a.as_bytes(), audit_ron_b.as_bytes());
    assert_eq!(audit_ron_a.digest, audit_ron_b.digest);
    assert_eq!(
        audit_ron_a.digest,
        compute_content_digest(audit_ron_a.as_bytes())
    );
}
