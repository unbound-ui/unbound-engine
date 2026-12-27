use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_PROFILE_ID_MAX_LEN, MOD_PROFILE_SCHEMA_VERSION, ModProfileDocument, ModProfileEntry,
    ModProfileFaultInjection, ModProfileStore, ModProfileStoreConfig, ModProfileStoreError,
    parse_mod_profile_json_bytes, parse_mod_profile_json_str, parse_mod_profile_ron_bytes,
    parse_mod_profile_ron_str, to_canonical_mod_profile_json, to_canonical_mod_profile_json_into,
    to_canonical_mod_profile_ron, to_canonical_mod_profile_ron_into, validate_profile_id,
};

fn hex_digest(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_profile(
    profile_id: &str,
    name: &str,
    generation: u64,
    entries: Vec<ModProfileEntry>,
    lock_hex: Option<String>,
) -> ModProfileDocument {
    ModProfileDocument::new(profile_id, name, entries, lock_hex, generation)
        .expect("valid profile document")
}

#[test]
fn e5_mod_profile_save_activate_history_and_generation_rollback_roundtrip() {
    let dir = TempDir::new().expect("tempdir");
    let store = ModProfileStore::with_config(dir.path(), ModProfileStoreConfig { max_history: 3 })
        .expect("create store");

    let e1 = vec![
        ModProfileEntry::new("core.engine", true, true, "1.0.0").expect("entry"),
        ModProfileEntry::new("world.biomes", true, false, "2.1.0").expect("entry"),
    ];
    let g1 = make_profile(
        "vanilla_plus",
        "Vanilla Plus G1",
        1,
        e1.clone(),
        Some(hex_digest('1')),
    );
    let rep1 = store.save_profile(&g1).expect("save g1");
    assert_eq!(rep1.previous_generation, None);
    assert_eq!(rep1.saved_generation, 1);
    assert!(!rep1.archived_previous_generation);
    assert!(!rep1.active_pointer_updated);

    let other = make_profile(
        "hardcore_coop",
        "Hardcore Co-op",
        1,
        vec![ModProfileEntry::new("core.engine", true, true, "1.0.0").expect("entry")],
        None,
    );
    store.save_profile(&other).expect("save other");

    // 激活 vanilla_plus
    let ptr = store
        .set_active_profile("vanilla_plus")
        .expect("set active");
    assert_eq!(ptr.active_profile_id, "vanilla_plus");
    assert_eq!(ptr.active_generation, 1);
    assert_eq!(ptr.profile_content_blake3_hex, g1.content_blake3_hex);

    // 连续演进到 G2, G3, G4, G5，验证有界历史快照裁剪（max_history = 3）
    let e2 = vec![
        ModProfileEntry::new("core.engine", true, true, "1.0.0").expect("entry"),
        ModProfileEntry::new("world.biomes", true, true, "2.2.0").expect("entry"),
        ModProfileEntry::new("ui.minimap", true, false, "0.4.0").expect("entry"),
    ];
    let g2 = make_profile(
        "vanilla_plus",
        "Vanilla Plus G2",
        2,
        e2.clone(),
        Some(hex_digest('2')),
    );
    let rep2 = store.save_profile(&g2).expect("save g2");
    assert_eq!(rep2.previous_generation, Some(1));
    assert!(rep2.archived_previous_generation);
    assert!(rep2.active_pointer_updated);

    let g3 = make_profile(
        "vanilla_plus",
        "Vanilla Plus G3",
        3,
        e2.clone(),
        Some(hex_digest('3')),
    );
    store.save_profile(&g3).expect("save g3");

    let g4 = make_profile(
        "vanilla_plus",
        "Vanilla Plus G4",
        4,
        e1.clone(),
        Some(hex_digest('4')),
    );
    let rep4 = store.save_profile(&g4).expect("save g4");
    assert!(rep4.pruned_generations.is_empty());

    let g5 = make_profile(
        "vanilla_plus",
        "Vanilla Plus G5",
        5,
        e1,
        Some(hex_digest('5')),
    );
    let rep5 = store.save_profile(&g5).expect("save g5");
    assert_eq!(rep5.pruned_generations, vec![1]);

    // 历史仅保留 [2, 3, 4]
    let history = store
        .list_profile_history("vanilla_plus")
        .expect("list history");
    let hist_gens: Vec<u64> = history.iter().map(|d| d.generation).collect();
    assert_eq!(hist_gens, vec![2, 3, 4]);
    assert_eq!(
        store
            .get_profile_history_generation("vanilla_plus", 1)
            .expect("get pruned"),
        None
    );

    // 按世代号回滚至 G2
    let rb = store
        .rollback_profile_to_generation("vanilla_plus", 2)
        .expect("rollback to g2");
    assert_eq!(rb.previous_generation, 5);
    assert_eq!(rb.restored_from_generation, 2);
    assert_eq!(rb.new_generation, 6);
    assert_eq!(rb.document.name, "Vanilla Plus G2");
    assert_eq!(rb.document.entries, e2);
    assert_eq!(rb.document.lockfile_blake3_hex, Some(hex_digest('2')));
    assert!(rb.active_pointer_updated);

    // 激活配置档同步指向回滚后的 G6
    let active = store
        .get_active_profile()
        .expect("get active")
        .expect("active exists");
    assert_eq!(active, rb.document);

    // 列表按 profile_id 字典序排列且正确标记 is_active
    let list = store.list_profiles().expect("list profiles");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].profile_id, "hardcore_coop");
    assert!(!list[0].is_active);
    assert_eq!(list[1].profile_id, "vanilla_plus");
    assert!(list[1].is_active);
    assert_eq!(list[1].generation, 6);

    // 拒绝非单调世代覆盖
    let stale = make_profile("vanilla_plus", "Stale", 6, vec![], None);
    let err = store
        .save_profile(&stale)
        .expect_err("must reject non-monotonic");
    assert!(matches!(
        err,
        ModProfileStoreError::NonMonotonicGeneration {
            current: 6,
            proposed: 6,
            ..
        }
    ));
}

#[test]
fn e5_mod_profile_fault_injection_auto_rollback_and_idempotent_recovery() {
    let dir = TempDir::new().expect("tempdir");
    let store = ModProfileStore::new(dir.path());

    let p1_g1 = make_profile(
        "alpha",
        "Alpha G1",
        1,
        vec![ModProfileEntry::new("core.base", true, true, "1.0.0").expect("entry")],
        Some(hex_digest('a')),
    );
    let p2_g1 = make_profile(
        "beta",
        "Beta G1",
        1,
        vec![ModProfileEntry::new("core.base", true, false, "1.0.0").expect("entry")],
        Some(hex_digest('b')),
    );
    store.save_profile(&p1_g1).expect("save alpha");
    store.save_profile(&p2_g1).expect("save beta");
    store.set_active_profile("alpha").expect("activate alpha");

    let p1_g2 = make_profile(
        "alpha",
        "Alpha G2",
        2,
        vec![
            ModProfileEntry::new("core.base", true, true, "1.0.0").expect("entry"),
            ModProfileEntry::new("combat.extra", true, false, "1.2.3").expect("entry"),
        ],
        Some(hex_digest('c')),
    );

    // 1. 替换前注入失败：自动清理临时文件，原配置档与激活指针 100% 完好
    let err_before = store
        .save_profile_with_fault(&p1_g2, ModProfileFaultInjection::FailBeforeReplace)
        .expect_err("fail before replace");
    assert!(matches!(
        err_before,
        ModProfileStoreError::RolledBack { .. }
    ));
    assert_eq!(
        store.get_profile("alpha").expect("read").as_ref(),
        Some(&p1_g1)
    );
    assert_eq!(
        store.get_active_profile().expect("active").as_ref(),
        Some(&p1_g1)
    );

    // 2. 替换期间注入失败：自动从 .bak 回滚并清理 .bak
    let err_during = store
        .save_profile_with_fault(&p1_g2, ModProfileFaultInjection::FailDuringReplaceRollback)
        .expect_err("fail during replace");
    assert!(matches!(
        err_during,
        ModProfileStoreError::RolledBack { .. }
    ));
    assert_eq!(
        store.get_profile("alpha").expect("read").as_ref(),
        Some(&p1_g1)
    );
    assert!(!store.profile_backup_path("alpha").expect("bak").exists());

    // 3. 模拟写盘半写崩溃：主文件半写损坏 + 残留 .tmp + 完整 .bak
    let err_crash = store
        .save_profile_with_fault(&p1_g2, ModProfileFaultInjection::SimulateHalfWriteCrash)
        .expect_err("simulate crash");
    assert!(matches!(
        err_crash,
        ModProfileStoreError::CrashSimulated { .. }
    ));
    assert!(store.get_profile("alpha").is_err());

    // 启动恢复应 100% 恢复 alpha G1 并清理残留 .tmp 与 .bak
    let rec1 = store.recover().expect("recover 1");
    assert!(rec1.had_recovery_actions());
    assert_eq!(rec1.restored_profiles, vec![String::from("alpha")]);
    assert!(!rec1.removed_temp_files.is_empty());
    assert_eq!(
        store.get_profile("alpha").expect("read").as_ref(),
        Some(&p1_g1)
    );
    assert_eq!(
        store.get_active_profile().expect("active").as_ref(),
        Some(&p1_g1)
    );

    // 幂等性验证：连续再次调用 recover() 无任何副作用
    let rec2 = store.recover().expect("recover 2");
    assert!(!rec2.had_recovery_actions());

    // 4. 切换激活指针时注入半写崩溃：recover() 恢复原激活指针 alpha
    let err_ptr_crash = store
        .set_active_profile_with_fault(
            "beta",
            ModProfileFaultInjection::SimulateActivePointerHalfWriteCrash,
        )
        .expect_err("simulate active pointer crash");
    assert!(matches!(
        err_ptr_crash,
        ModProfileStoreError::CrashSimulated { .. }
    ));
    assert!(store.get_active_profile().is_err());

    let rec_ptr = store.recover().expect("recover active pointer");
    assert!(rec_ptr.active_pointer_restored);
    assert!(!rec_ptr.removed_temp_files.is_empty());
    assert_eq!(
        store.get_active_profile().expect("active").as_ref(),
        Some(&p1_g1)
    );
    assert!(!store.recover().expect("idempotent").had_recovery_actions());
}

#[test]
fn e5_mod_profile_rejects_tampering_invalid_inputs_and_unknown_fields() {
    // 非法 profile_id（空串、路径穿越、分隔符、大写、超长）
    for bad in [
        "",
        ".",
        "..",
        "../etc/passwd",
        "a/b",
        "a\\b",
        "BadId",
        "_bad",
        "-bad",
    ] {
        assert!(matches!(
            validate_profile_id(bad),
            Err(ModProfileStoreError::InvalidProfileId { .. })
        ));
    }
    let overlong = "x".repeat(MOD_PROFILE_ID_MAX_LEN + 1);
    assert!(matches!(
        validate_profile_id(&overlong),
        Err(ModProfileStoreError::InvalidProfileId { .. })
    ));

    // 重复 mod_id
    let dup = ModProfileDocument::new(
        "dup_test",
        "Dup Test",
        vec![
            ModProfileEntry::new("mod.one", true, false, "1.0.0").expect("entry"),
            ModProfileEntry::new("mod.one", false, true, "1.0.1").expect("entry"),
        ],
        None,
        1,
    );
    assert!(matches!(
        dup,
        Err(ModProfileStoreError::DuplicateModId { .. })
    ));

    // 磁盘篡改校验
    let dir = TempDir::new().expect("tempdir");
    let store = ModProfileStore::new(dir.path());
    let doc = make_profile(
        "tamper_check",
        "Tamper Check",
        1,
        vec![ModProfileEntry::new("core.base", true, true, "1.0.0").expect("entry")],
        Some(hex_digest('9')),
    );
    store.save_profile(&doc).expect("save");
    let path = store.profile_path("tamper_check").expect("path");
    let raw = fs::read_to_string(&path).expect("read raw");
    let tampered = raw.replacen("enabled: true", "enabled: false", 1);
    fs::write(&path, tampered).expect("write tampered");

    let err = store
        .get_profile("tamper_check")
        .expect_err("must detect tamper");
    assert!(matches!(
        err,
        ModProfileStoreError::IntegrityMismatch { .. }
    ));

    // 未知字段拒绝（RON 与 JSON）
    let valid_ron = to_canonical_mod_profile_ron(&doc).expect("ron");
    let unknown_ron = valid_ron.replacen(
        &format!("schema_version: {MOD_PROFILE_SCHEMA_VERSION},"),
        &format!("schema_version: {MOD_PROFILE_SCHEMA_VERSION},\n    injected_field: 123,"),
        1,
    );
    assert!(matches!(
        parse_mod_profile_ron_bytes(unknown_ron.as_bytes(), "unknown_ron"),
        Err(ModProfileStoreError::RonCodec { .. })
    ));

    let valid_json = to_canonical_mod_profile_json(&doc).expect("json");
    let unknown_json = valid_json.replacen(
        &format!("\"schema_version\": {MOD_PROFILE_SCHEMA_VERSION},"),
        &format!("\"schema_version\": {MOD_PROFILE_SCHEMA_VERSION},\n  \"injected_field\": 123,"),
        1,
    );
    assert!(matches!(
        parse_mod_profile_json_bytes(unknown_json.as_bytes(), "unknown_json"),
        Err(ModProfileStoreError::JsonCodec { .. })
    ));
}

#[test]
fn e5_mod_profile_canonical_ron_json_roundtrip_reuse_buffer_and_input_order_determinism() {
    let entries = vec![
        ModProfileEntry::new("core.base", true, true, "1.0.0").expect("entry"),
        ModProfileEntry::new("audio.reverb", false, false, "0.5.0-rc.1").expect("entry"),
        ModProfileEntry::new("render.lut", true, true, "3.2.1+git.42").expect("entry"),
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

    let doc_1 = ModProfileDocument::with_metadata(
        "ranked_preset",
        "Ranked Preset",
        entries.clone(),
        Some(hex_digest('f')),
        7,
        tags_1,
        meta_1,
    )
    .expect("doc_1");
    let doc_2 = ModProfileDocument::with_metadata(
        "ranked_preset",
        "Ranked Preset",
        entries,
        Some(hex_digest('f')),
        7,
        tags_2,
        meta_2,
    )
    .expect("doc_2");

    assert_eq!(doc_1.content_blake3_hex, doc_2.content_blake3_hex);

    // RON 规范化导出、复用脏缓冲与往返逐字节一致
    let ron_1 = to_canonical_mod_profile_ron(&doc_1).expect("ron 1");
    let mut ron_reuse = String::from("STALE_DIRTY_BUFFER_CONTENT_RON");
    to_canonical_mod_profile_ron_into(&doc_2, &mut ron_reuse).expect("ron into");
    assert_eq!(ron_1, ron_reuse);
    assert!(!ron_1.contains('\r'));
    assert!(ron_1.ends_with('\n'));
    let parsed_ron = parse_mod_profile_ron_str(&ron_1, "ron_roundtrip").expect("parse ron");
    assert_eq!(parsed_ron, doc_1);

    // JSON 规范化导出、复用脏缓冲与往返逐字节一致
    let json_1 = to_canonical_mod_profile_json(&doc_1).expect("json 1");
    let mut json_reuse = String::from("STALE_DIRTY_BUFFER_CONTENT_JSON");
    to_canonical_mod_profile_json_into(&doc_2, &mut json_reuse).expect("json into");
    assert_eq!(json_1, json_reuse);
    assert!(!json_1.contains('\r'));
    assert!(json_1.ends_with('\n'));
    let parsed_json = parse_mod_profile_json_str(&json_1, "json_roundtrip").expect("parse json");
    assert_eq!(parsed_json, doc_1);

    // 乱序 JSON 字段输入经规范化再导出后逐字节一致
    let shuffled_json = format!(
        "{{\n  \"content_blake3_hex\": \"{}\",\n  \"generation\": 7,\n  \"metadata\": {{\"notes\": \"Line1 / Line2 \\\"quoted\\\" \\\\path\", \"channel\": \"stable\", \"author\": \"persist-team\"}},\n  \"tags\": [\"tier:ranked\", \"alpha_pack\", \"season/2026\"],\n  \"lockfile_blake3_hex\": \"{}\",\n  \"entries\": [\n    {{\"declared_version\": \"1.0.0\", \"pinned\": true, \"enabled\": true, \"mod_id\": \"core.base\"}},\n    {{\"declared_version\": \"0.5.0-rc.1\", \"pinned\": false, \"enabled\": false, \"mod_id\": \"audio.reverb\"}},\n    {{\"declared_version\": \"3.2.1+git.42\", \"pinned\": true, \"enabled\": true, \"mod_id\": \"render.lut\"}}\n  ],\n  \"name\": \"Ranked Preset\",\n  \"profile_id\": \"ranked_preset\",\n  \"schema_version\": 1\n}}",
        doc_1.content_blake3_hex,
        hex_digest('f')
    );
    let parsed_shuffled =
        parse_mod_profile_json_str(&shuffled_json, "shuffled_json").expect("parse shuffled");
    assert_eq!(parsed_shuffled, doc_1);
    let reexported_json = to_canonical_mod_profile_json(&parsed_shuffled).expect("reexport");
    assert_eq!(reexported_json, json_1);
}
