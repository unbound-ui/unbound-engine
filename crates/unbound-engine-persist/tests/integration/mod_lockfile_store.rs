use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_LOCKFILE_SCHEMA_VERSION, ModLockfileDriftKind, ModLockfileEntry, ModLockfileFaultInjection,
    ModLockfileSnapshot, ModLockfileStore, ModLockfileStoreConfig, ModLockfileStoreError,
    ModProfileDocument, ModProfileEntry, parse_mod_lockfile_json_bytes,
    parse_mod_lockfile_json_str, parse_mod_lockfile_ron_bytes, parse_mod_lockfile_ron_str,
    to_canonical_mod_lockfile_json, to_canonical_mod_lockfile_json_into,
    to_canonical_mod_lockfile_ron, to_canonical_mod_lockfile_ron_into,
    verify_lockfile_profile_binding,
};

fn hex_digest(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_entry(
    mod_id: &str,
    version: &str,
    enabled: bool,
    pinned: bool,
    manifest_ch: char,
    vfs_ch: char,
) -> ModLockfileEntry {
    ModLockfileEntry::new(
        mod_id,
        version,
        enabled,
        pinned,
        hex_digest(manifest_ch),
        hex_digest(vfs_ch),
    )
    .expect("valid lockfile entry")
}

#[test]
fn mod_lockfile_save_activate_bounded_history_and_generation_rollback() {
    let dir = TempDir::new().expect("tempdir");
    let store =
        ModLockfileStore::with_config(dir.path(), ModLockfileStoreConfig { max_history: 3 })
            .expect("create store");

    let e1 = vec![
        make_entry("world.biomes", "2.1.0", true, false, '2', '3'),
        make_entry("core.engine", "1.0.0", true, true, '0', '1'),
    ];
    let g1 = ModLockfileSnapshot::new("vanilla_plus", 1, hex_digest('a'), 1, e1.clone())
        .expect("snap g1");
    let rep1 = store.save_snapshot(&g1).expect("save g1");
    assert_eq!(rep1.previous_generation, None);
    assert_eq!(rep1.saved_generation, 1);
    assert!(!rep1.archived_previous_generation);
    assert!(!rep1.active_pointer_updated);

    let other = ModLockfileSnapshot::new(
        "hardcore_coop",
        1,
        hex_digest('b'),
        1,
        vec![make_entry("core.engine", "1.0.0", true, true, '0', '1')],
    )
    .expect("other snap");
    store.save_snapshot(&other).expect("save other");

    // 激活 vanilla_plus
    let ptr = store
        .set_active_lockfile("vanilla_plus")
        .expect("set active");
    assert_eq!(ptr.active_profile_id, "vanilla_plus");
    assert_eq!(ptr.active_generation, 1);
    assert_eq!(ptr.lockfile_blake3_hex, g1.lockfile_blake3_hex);
    assert_eq!(ptr.snapshot_content_blake3_hex, g1.content_blake3_hex);

    // 连续演进到 G2, G3, G4, G5，验证有界历史快照裁剪（max_history = 3）
    let e2 = vec![
        make_entry("core.engine", "1.0.0", true, true, '0', '1'),
        make_entry("ui.minimap", "0.4.0", true, false, '4', '5'),
        make_entry("world.biomes", "2.2.0", true, true, '6', '7'),
    ];
    let g2 = ModLockfileSnapshot::new("vanilla_plus", 2, hex_digest('c'), 2, e2.clone())
        .expect("snap g2");
    let rep2 = store.save_snapshot(&g2).expect("save g2");
    assert_eq!(rep2.previous_generation, Some(1));
    assert!(rep2.archived_previous_generation);
    assert!(rep2.active_pointer_updated);

    let g3 = ModLockfileSnapshot::new("vanilla_plus", 3, hex_digest('d'), 3, e2.clone())
        .expect("snap g3");
    store.save_snapshot(&g3).expect("save g3");

    let g4 = ModLockfileSnapshot::new("vanilla_plus", 4, hex_digest('e'), 4, e1.clone())
        .expect("snap g4");
    let rep4 = store.save_snapshot(&g4).expect("save g4");
    assert!(rep4.pruned_generations.is_empty());

    let g5 = ModLockfileSnapshot::new("vanilla_plus", 5, hex_digest('f'), 5, e1).expect("snap g5");
    let rep5 = store.save_snapshot(&g5).expect("save g5");
    assert_eq!(rep5.pruned_generations, vec![1]);

    // 历史仅保留 [2, 3, 4]
    let history = store
        .list_snapshot_history("vanilla_plus")
        .expect("list history");
    let hist_gens: Vec<u64> = history.iter().map(|d| d.generation).collect();
    assert_eq!(hist_gens, vec![2, 3, 4]);
    assert_eq!(
        store
            .get_snapshot_history_generation("vanilla_plus", 1)
            .expect("get pruned"),
        None
    );

    // 按世代号回滚至 G2（生成新单调世代 G6）
    let rb = store
        .rollback_to_generation("vanilla_plus", 2)
        .expect("rollback to g2");
    assert_eq!(rb.previous_generation, 5);
    assert_eq!(rb.restored_from_generation, 2);
    assert_eq!(rb.new_generation, 6);
    assert_eq!(rb.snapshot.profile_generation, 2);
    assert_eq!(rb.snapshot.profile_content_blake3_hex, hex_digest('c'));
    assert_eq!(rb.snapshot.lockfile_blake3_hex, g2.lockfile_blake3_hex);
    assert!(rb.active_pointer_updated);

    let active = store
        .get_active_snapshot()
        .expect("get active")
        .expect("active exists");
    assert_eq!(active, rb.snapshot);

    // 列表按 profile_id 字典序排列且正确标记 is_active
    let list = store.list_snapshots().expect("list snapshots");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].profile_id, "hardcore_coop");
    assert!(!list[0].is_active);
    assert_eq!(list[1].profile_id, "vanilla_plus");
    assert!(list[1].is_active);
    assert_eq!(list[1].generation, 6);

    // 拒绝非单调世代覆盖与已裁剪世代回滚
    let stale = ModLockfileSnapshot::new("vanilla_plus", 6, hex_digest('9'), 6, vec![])
        .expect("stale snap");
    assert!(matches!(
        store.save_snapshot(&stale),
        Err(ModLockfileStoreError::NonMonotonicGeneration {
            current: 6,
            proposed: 6,
            ..
        })
    ));
    assert!(matches!(
        store.rollback_to_generation("vanilla_plus", 1),
        Err(ModLockfileStoreError::GenerationNotFound { generation: 1, .. })
    ));
}

#[test]
fn mod_lockfile_profile_binding_drift_tampering_invalid_ids_and_unknown_fields() {
    let dir = TempDir::new().expect("tempdir");
    let store = ModLockfileStore::new(dir.path());

    // 构造配置档与严格绑定的锁文件快照
    let profile_entries = vec![
        ModProfileEntry::new("core.engine", true, true, "1.0.0").expect("p entry"),
        ModProfileEntry::new("world.biomes", true, false, "2.1.0").expect("p entry"),
    ];
    let lock_entries = vec![
        make_entry("world.biomes", "2.1.0", true, false, '2', '3'),
        make_entry("core.engine", "1.0.0", true, true, '0', '1'),
    ];
    let probe_snap =
        ModLockfileSnapshot::new("campaign_main", 1, hex_digest('0'), 1, lock_entries.clone())
            .expect("probe");
    let profile = ModProfileDocument::new(
        "campaign_main",
        "Campaign Main",
        profile_entries,
        Some(probe_snap.lockfile_blake3_hex.clone()),
        1,
    )
    .expect("profile");

    let bound_snap = ModLockfileSnapshot::from_profile(
        &profile,
        1,
        lock_entries.clone(),
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("bound snap");
    assert_eq!(
        bound_snap.lockfile_blake3_hex,
        probe_snap.lockfile_blake3_hex
    );

    store
        .save_snapshot_for_profile(&bound_snap, &profile)
        .expect("save bound");
    store
        .set_active_lockfile("campaign_main")
        .expect("activate");

    let ok_report = store
        .verify_active_binding(&profile)
        .expect("verify active binding");
    assert!(ok_report.is_bound);
    assert!(ok_report.drifts.is_empty());

    // 构造漂移配置档：世代变更、lockfile_blake3_hex 不匹配、版本漂移、启用/锁定状态漂移、缺失与多余 Mod
    let drifted_profile = ModProfileDocument::new(
        "campaign_main",
        "Campaign Drifted",
        vec![
            ModProfileEntry::new("core.engine", false, false, "1.1.0").expect("p entry"),
            ModProfileEntry::new("audio.reverb", true, true, "0.8.0").expect("p entry"),
        ],
        Some(hex_digest('f')),
        2,
    )
    .expect("drifted profile");

    let drift_report = store
        .verify_profile_binding(&drifted_profile)
        .expect("verify drift");
    assert!(!drift_report.is_bound);
    let kinds: BTreeSet<ModLockfileDriftKind> =
        drift_report.drifts.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&ModLockfileDriftKind::ProfileGenerationDrift));
    assert!(kinds.contains(&ModLockfileDriftKind::ProfileContentDigestDrift));
    assert!(kinds.contains(&ModLockfileDriftKind::ProfileLockfileDigestMismatch));
    assert!(kinds.contains(&ModLockfileDriftKind::ModVersionDrift));
    assert!(kinds.contains(&ModLockfileDriftKind::ModEnabledStateDrift));
    assert!(kinds.contains(&ModLockfileDriftKind::ModPinnedStateDrift));
    assert!(kinds.contains(&ModLockfileDriftKind::MissingLockedMod));
    assert!(kinds.contains(&ModLockfileDriftKind::ExtraLockedMod));

    // save_snapshot_for_profile 拒绝保存与配置档漂移的快照
    let mismatch_snap = bound_snap
        .next_generation(
            1,
            profile.content_blake3_hex.clone(),
            lock_entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("mismatch snap");
    assert!(matches!(
        store.save_snapshot_for_profile(&mismatch_snap, &drifted_profile),
        Err(ModLockfileStoreError::ProfileBindingDrift { .. })
    ));

    // 不同 profile_id 触发 ProfileIdMismatch
    let other_profile =
        ModProfileDocument::new("sandbox_mode", "Sandbox", vec![], None, 1).expect("other profile");
    let id_mismatch =
        verify_lockfile_profile_binding(&bound_snap, &other_profile).expect("id mismatch");
    assert!(!id_mismatch.is_bound);
    assert!(
        id_mismatch
            .drifts
            .iter()
            .any(|d| d.kind == ModLockfileDriftKind::ProfileIdMismatch)
    );

    // 非法 profile_id 与重复 mod_id 拦截
    for bad_id in ["", "../escape", "a/b", "a\\b", "UpperCase", "-bad"] {
        assert!(matches!(
            ModLockfileSnapshot::new(bad_id, 1, hex_digest('1'), 1, vec![]),
            Err(ModLockfileStoreError::InvalidProfileId { .. })
        ));
    }
    let dup = ModLockfileSnapshot::new(
        "dup_case",
        1,
        hex_digest('1'),
        1,
        vec![
            make_entry("mod.dup", "1.0.0", true, true, '1', '2'),
            make_entry("mod.dup", "1.0.1", false, false, '3', '4'),
        ],
    );
    assert!(matches!(
        dup,
        Err(ModLockfileStoreError::DuplicateModId { .. })
    ));

    // 磁盘篡改检测
    let path = store.snapshot_path("campaign_main").expect("path");
    let raw = fs::read_to_string(&path).expect("read raw");
    let tampered = raw.replacen("enabled: true", "enabled: false", 1);
    fs::write(&path, tampered).expect("write tampered");
    assert!(matches!(
        store.get_snapshot("campaign_main"),
        Err(ModLockfileStoreError::IntegrityMismatch { .. })
    ));

    // 未知字段拒绝（RON 与 JSON）
    let valid_ron = to_canonical_mod_lockfile_ron(&bound_snap).expect("ron");
    let unknown_ron = valid_ron.replacen(
        &format!("schema_version: {MOD_LOCKFILE_SCHEMA_VERSION},"),
        &format!("schema_version: {MOD_LOCKFILE_SCHEMA_VERSION},\n    extra_unknown: true,"),
        1,
    );
    assert!(matches!(
        parse_mod_lockfile_ron_bytes(unknown_ron.as_bytes(), "unknown_ron"),
        Err(ModLockfileStoreError::RonCodec { .. })
    ));

    let valid_json = to_canonical_mod_lockfile_json(&bound_snap).expect("json");
    let unknown_json = valid_json.replacen(
        &format!("\"schema_version\": {MOD_LOCKFILE_SCHEMA_VERSION},"),
        &format!("\"schema_version\": {MOD_LOCKFILE_SCHEMA_VERSION},\n  \"extra_unknown\": 42,"),
        1,
    );
    assert!(matches!(
        parse_mod_lockfile_json_bytes(unknown_json.as_bytes(), "unknown_json"),
        Err(ModLockfileStoreError::JsonCodec { .. })
    ));
}

#[test]
fn mod_lockfile_fault_injection_auto_rollback_and_idempotent_crash_recovery() {
    let dir = TempDir::new().expect("tempdir");
    let store = ModLockfileStore::new(dir.path());

    let a_g1 = ModLockfileSnapshot::new(
        "alpha",
        1,
        hex_digest('a'),
        1,
        vec![make_entry("core.base", "1.0.0", true, true, '1', '2')],
    )
    .expect("alpha g1");
    let b_g1 = ModLockfileSnapshot::new(
        "beta",
        1,
        hex_digest('b'),
        1,
        vec![make_entry("core.base", "1.0.0", true, false, '3', '4')],
    )
    .expect("beta g1");
    store.save_snapshot(&a_g1).expect("save alpha");
    store.save_snapshot(&b_g1).expect("save beta");
    store.set_active_lockfile("alpha").expect("activate alpha");

    let a_g2 = a_g1
        .next_generation(
            2,
            hex_digest('c'),
            vec![
                make_entry("core.base", "1.0.0", true, true, '1', '2'),
                make_entry("combat.extra", "1.2.3", true, false, '5', '6'),
            ],
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("alpha g2");

    // 1. 替换前故障注入：自动清理临时文件，原快照与激活指针完好
    assert!(matches!(
        store.save_snapshot_with_fault(&a_g2, ModLockfileFaultInjection::FailBeforeReplace),
        Err(ModLockfileStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.get_snapshot("alpha").expect("read").as_ref(),
        Some(&a_g1)
    );
    assert_eq!(
        store.get_active_snapshot().expect("active").as_ref(),
        Some(&a_g1)
    );

    // 2. 替换期间故障注入：自动从 .bak 回滚并清理 .bak
    assert!(matches!(
        store.save_snapshot_with_fault(&a_g2, ModLockfileFaultInjection::FailDuringReplaceRollback),
        Err(ModLockfileStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.get_snapshot("alpha").expect("read").as_ref(),
        Some(&a_g1)
    );
    assert!(!store.snapshot_backup_path("alpha").expect("bak").exists());

    // 3. 模拟写盘半写崩溃：未恢复前读取失败，recover() 无损恢复 alpha G1 并清理残留
    assert!(matches!(
        store.save_snapshot_with_fault(&a_g2, ModLockfileFaultInjection::SimulateHalfWriteCrash),
        Err(ModLockfileStoreError::CrashSimulated { .. })
    ));
    assert!(store.get_snapshot("alpha").is_err());

    let rec1 = store.recover().expect("recover 1");
    assert!(rec1.had_recovery_actions());
    assert_eq!(rec1.restored_snapshots, vec![String::from("alpha")]);
    assert!(!rec1.removed_temp_files.is_empty());
    assert_eq!(
        store.get_snapshot("alpha").expect("read").as_ref(),
        Some(&a_g1)
    );
    assert_eq!(
        store.get_active_snapshot().expect("active").as_ref(),
        Some(&a_g1)
    );

    // 幂等性验证：二次调用 recover() 零副作用
    let rec2 = store.recover().expect("recover 2");
    assert!(!rec2.had_recovery_actions());

    // 4. 切换激活指针期间半写崩溃：recover() 恢复原激活指针 alpha
    assert!(matches!(
        store.set_active_lockfile_with_fault(
            "beta",
            ModLockfileFaultInjection::SimulateActivePointerHalfWriteCrash
        ),
        Err(ModLockfileStoreError::CrashSimulated { .. })
    ));
    assert!(store.get_active_snapshot().is_err());

    let rec_ptr = store.recover().expect("recover active pointer");
    assert!(rec_ptr.active_pointer_restored);
    assert!(!rec_ptr.removed_temp_files.is_empty());
    assert_eq!(
        store.get_active_snapshot().expect("active").as_ref(),
        Some(&a_g1)
    );
    assert!(!store.recover().expect("idempotent").had_recovery_actions());
}

#[test]
fn mod_lockfile_canonical_ron_json_roundtrip_reuse_buffer_and_input_order_determinism() {
    let entries_1 = vec![
        make_entry("render.lut", "3.2.1+git.42", true, true, '5', '6'),
        make_entry("core.base", "1.0.0", true, true, '1', '2'),
        make_entry("audio.reverb", "0.5.0-rc.1", false, false, '3', '4'),
    ];
    let entries_2 = vec![
        make_entry("audio.reverb", "0.5.0-rc.1", false, false, '3', '4'),
        make_entry("render.lut", "3.2.1+git.42", true, true, '5', '6'),
        make_entry("core.base", "1.0.0", true, true, '1', '2'),
    ];

    let mut tags_1 = BTreeSet::new();
    for t in ["tier:ranked", "season/2026", "alpha_pack"] {
        tags_1.insert(String::from(t));
    }
    let mut meta_1 = BTreeMap::new();
    meta_1.insert(
        String::from("notes"),
        String::from("Line1 / Line2 \"quoted\" \\path"),
    );
    meta_1.insert(String::from("author"), String::from("persist-team"));
    meta_1.insert(String::from("channel"), String::from("stable"));

    let mut tags_2 = BTreeSet::new();
    for t in ["alpha_pack", "tier:ranked", "season/2026"] {
        tags_2.insert(String::from(t));
    }
    let mut meta_2 = BTreeMap::new();
    meta_2.insert(String::from("channel"), String::from("stable"));
    meta_2.insert(String::from("author"), String::from("persist-team"));
    meta_2.insert(
        String::from("notes"),
        String::from("Line1 / Line2 \"quoted\" \\path"),
    );

    let snap_1 = ModLockfileSnapshot::with_metadata(
        "ranked_preset",
        4,
        hex_digest('d'),
        7,
        entries_1,
        tags_1,
        meta_1,
    )
    .expect("snap_1");
    let snap_2 = ModLockfileSnapshot::with_metadata(
        "ranked_preset",
        4,
        hex_digest('d'),
        7,
        entries_2,
        tags_2,
        meta_2,
    )
    .expect("snap_2");

    assert_eq!(snap_1, snap_2);
    assert_eq!(snap_1.lockfile_blake3_hex, snap_2.lockfile_blake3_hex);
    assert_eq!(snap_1.content_blake3_hex, snap_2.content_blake3_hex);

    // RON 规范化导出、复用脏缓冲与往返逐字节一致
    let ron_1 = to_canonical_mod_lockfile_ron(&snap_1).expect("ron 1");
    let mut ron_reuse = String::from("STALE_DIRTY_BUFFER_CONTENT_RON");
    to_canonical_mod_lockfile_ron_into(&snap_2, &mut ron_reuse).expect("ron into");
    assert_eq!(ron_1, ron_reuse);
    assert!(!ron_1.contains('\r'));
    assert!(ron_1.ends_with('\n'));
    let parsed_ron = parse_mod_lockfile_ron_str(&ron_1, "ron_rt").expect("parse ron");
    assert_eq!(parsed_ron, snap_1);

    // JSON 规范化导出、复用脏缓冲与往返逐字节一致
    let json_1 = to_canonical_mod_lockfile_json(&snap_1).expect("json 1");
    let mut json_reuse = String::from("STALE_DIRTY_BUFFER_CONTENT_JSON");
    to_canonical_mod_lockfile_json_into(&snap_2, &mut json_reuse).expect("json into");
    assert_eq!(json_1, json_reuse);
    assert!(!json_1.contains('\r'));
    assert!(json_1.ends_with('\n'));
    let parsed_json = parse_mod_lockfile_json_str(&json_1, "json_rt").expect("parse json");
    assert_eq!(parsed_json, snap_1);

    // 乱序 JSON 字段输入经规范化再导出后逐字节一致
    let shuffled_json = format!(
        "{{\n  \"content_blake3_hex\": \"{}\",\n  \"generation\": 7,\n  \"metadata\": {{\"notes\": \"Line1 / Line2 \\\"quoted\\\" \\\\path\", \"channel\": \"stable\", \"author\": \"persist-team\"}},\n  \"tags\": [\"tier:ranked\", \"alpha_pack\", \"season/2026\"],\n  \"lockfile_blake3_hex\": \"{}\",\n  \"entries\": [\n    {{\"vfs_blake3_hex\": \"{}\", \"manifest_blake3_hex\": \"{}\", \"pinned\": false, \"enabled\": false, \"resolved_version\": \"0.5.0-rc.1\", \"mod_id\": \"audio.reverb\"}},\n    {{\"vfs_blake3_hex\": \"{}\", \"manifest_blake3_hex\": \"{}\", \"pinned\": true, \"enabled\": true, \"resolved_version\": \"1.0.0\", \"mod_id\": \"core.base\"}},\n    {{\"vfs_blake3_hex\": \"{}\", \"manifest_blake3_hex\": \"{}\", \"pinned\": true, \"enabled\": true, \"resolved_version\": \"3.2.1+git.42\", \"mod_id\": \"render.lut\"}}\n  ],\n  \"profile_content_blake3_hex\": \"{}\",\n  \"profile_generation\": 4,\n  \"profile_id\": \"ranked_preset\",\n  \"schema_version\": 1\n}}",
        snap_1.content_blake3_hex,
        snap_1.lockfile_blake3_hex,
        hex_digest('4'),
        hex_digest('3'),
        hex_digest('2'),
        hex_digest('1'),
        hex_digest('6'),
        hex_digest('5'),
        hex_digest('d')
    );
    let parsed_shuffled =
        parse_mod_lockfile_json_str(&shuffled_json, "shuffled_json").expect("parse shuffled");
    assert_eq!(parsed_shuffled, snap_1);
    let reexported_json = to_canonical_mod_lockfile_json(&parsed_shuffled).expect("reexport");
    assert_eq!(reexported_json, json_1);
}
