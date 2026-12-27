use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES, ModProfileDeltaApprovalOptions,
    ModProfileDeltaModEntry, ModProfileDeltaPatchFaultInjection,
    ModProfileDeltaPatchRecoverySource, ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStore,
    ModProfileDeltaPatchStoreConfig, ModProfileDeltaPatchStoreError,
    ModProfileDeltaPreflightVerdict, ModProfileDeltaProfileRecord, ModProfileDeltaProtectionPolicy,
    ModProfileSetBaselineSnapshot, parse_mod_profile_delta_patch_json_bytes,
    parse_mod_profile_delta_patch_json_str, parse_mod_profile_delta_patch_ron_bytes,
    parse_mod_profile_delta_patch_ron_str, to_canonical_mod_profile_delta_patch_json,
    to_canonical_mod_profile_delta_patch_json_into, to_canonical_mod_profile_delta_patch_ron,
    to_canonical_mod_profile_delta_patch_ron_into,
};

fn mk_mod(
    mod_id: &str,
    enabled: bool,
    pinned: bool,
    priority: u32,
    version: &str,
) -> ModProfileDeltaModEntry {
    let mut entry = ModProfileDeltaModEntry::new(mod_id, enabled, pinned, priority, version)
        .expect("valid mod entry");
    entry.tags.insert(String::from("verified"));
    entry
        .config_overrides
        .insert(String::from("render.quality"), String::from("high"));
    entry
}

fn mk_profile(
    profile_id: &str,
    display_name: &str,
    protection: ModProfileDeltaProtectionPolicy,
    mods: Vec<ModProfileDeltaModEntry>,
) -> ModProfileDeltaProfileRecord {
    let mut map = BTreeMap::new();
    for entry in mods {
        map.insert(entry.mod_id.clone(), entry);
    }
    ModProfileDeltaProfileRecord {
        profile_id: profile_id.to_owned(),
        display_name: display_name.to_owned(),
        description: format!("profile {profile_id}"),
        protection,
        tags: BTreeSet::from([String::from("spec293")]),
        metadata: BTreeMap::from([(String::from("owner"), String::from("persist-track"))]),
        mods: map,
    }
}

fn baseline_v1() -> ModProfileSetBaselineSnapshot {
    let system_default = mk_profile(
        "default",
        "System Default",
        ModProfileDeltaProtectionPolicy::SystemDefault,
        vec![
            mk_mod("core.engine", true, true, 10, "1.0.0"),
            mk_mod("ui.base", true, false, 20, "1.2.0"),
        ],
    );
    let arena = mk_profile(
        "arena",
        "Arena Loadout",
        ModProfileDeltaProtectionPolicy::Standard,
        vec![
            mk_mod("core.engine", true, true, 10, "1.0.0"),
            mk_mod("combat.arena", true, false, 30, "2.0.0"),
        ],
    );
    ModProfileSetBaselineSnapshot {
        workspace_id: String::from("ws.mod-profiles"),
        revision: 1,
        default_profile_id: String::from("default"),
        active_profile_id: String::from("arena"),
        profiles: BTreeMap::from([
            (String::from("default"), system_default),
            (String::from("arena"), arena),
        ]),
        core_mod_ids: BTreeSet::from([String::from("core.engine")]),
    }
}

#[test]
fn end_to_end_save_history_pruning_diff_rollback_and_replay() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModProfileDeltaPatchStore::open_with_config(
        tmp.path(),
        ModProfileDeltaPatchStoreConfig {
            max_history: 3,
            max_quarantine: 4,
            max_payload_bytes: MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        },
    )
    .expect("open store");

    let b1 = baseline_v1();

    // v1 -> v2: arena 新增一个 Mod
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.profiles.get_mut("arena").expect("arena").mods.insert(
        String::from("fx.particles"),
        mk_mod("fx.particles", true, false, 40, "1.1.0"),
    );
    let p1 = ModProfileDeltaPatchSnapshot::from_baselines(
        "patch-v1-to-v2",
        1,
        "author-a",
        "enable particle fx in arena",
        None,
        &b1,
        &b2,
        BTreeMap::from([(String::from("stage"), String::from("dev"))]),
    )
    .expect("p1");
    let r1 = store.save_snapshot(&p1).expect("save p1");
    assert_eq!(r1.previous_sequence, None);
    assert_eq!(r1.saved_sequence, 1);
    assert!(!r1.archived_previous);

    // 禁止非递增序号与重复 patch_id
    assert!(matches!(
        store.save_snapshot(&p1),
        Err(ModProfileDeltaPatchStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));

    // v2 -> v3: 新增 coop 配置方案并切换 active
    let mut b3 = b2.clone();
    b3.revision = 3;
    b3.profiles.insert(
        String::from("coop"),
        mk_profile(
            "coop",
            "Co-op Campaign",
            ModProfileDeltaProtectionPolicy::Standard,
            vec![
                mk_mod("core.engine", true, true, 10, "1.0.0"),
                mk_mod("net.coop", true, false, 25, "1.0.0"),
            ],
        ),
    );
    b3.active_profile_id = String::from("coop");
    let p2 = ModProfileDeltaPatchSnapshot::from_baselines(
        "patch-v2-to-v3",
        2,
        "author-b",
        "add coop profile and activate",
        Some(p1.content_blake3_hex.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("p2");
    assert_eq!(
        p2.preflight_audit.verdict,
        ModProfileDeltaPreflightVerdict::Warning
    );
    let r2 = store.save_snapshot(&p2).expect("save p2");
    assert_eq!(r2.previous_sequence, Some(1));
    assert!(r2.archived_previous);

    // v3 -> v4: 升级 net.coop 版本
    let mut b4 = b3.clone();
    b4.revision = 4;
    b4.profiles
        .get_mut("coop")
        .expect("coop")
        .mods
        .get_mut("net.coop")
        .expect("net.coop")
        .declared_version = String::from("1.0.1");
    let p3 = ModProfileDeltaPatchSnapshot::from_baselines(
        "patch-v3-to-v4",
        3,
        "author-b",
        "bump net.coop to 1.0.1",
        Some(p2.content_blake3_hex.clone()),
        &b3,
        &b4,
        BTreeMap::new(),
    )
    .expect("p3");
    store.save_snapshot(&p3).expect("save p3");

    // 按 patch_id 查询与双序号结构化 diff
    let by_id = store
        .load_by_patch_id("patch-v1-to-v2")
        .expect("query")
        .expect("found");
    assert_eq!(by_id, p1);
    let diff = store.diff_sequences(1, 3).expect("diff 1->3");
    assert_eq!(diff.from_sequence, 1);
    assert_eq!(diff.to_sequence, 3);
    assert!(!diff.entries.is_empty());
    assert_eq!(diff.diff_blake3_hex.len(), 64);

    // 历史修订全量与截断回放
    let partial_replay = store
        .replay_history_onto_baseline(&b1, Some(2), &ModProfileDeltaApprovalOptions::default())
        .expect("partial replay");
    assert_eq!(partial_replay.applied_sequences, vec![1, 2]);
    assert_eq!(partial_replay.resulting_snapshot, b3);

    let full_replay = store
        .replay_history_onto_baseline(&b1, None, &ModProfileDeltaApprovalOptions::default())
        .expect("full replay");
    assert_eq!(full_replay.applied_sequences, vec![1, 2, 3]);
    assert_eq!(full_replay.final_revision, 4);
    assert_eq!(full_replay.resulting_snapshot, b4);

    // 直接对 b3 应用当前活跃补丁 p3
    let applied_active = store
        .apply_active_to_baseline(&b3)
        .expect("apply active p3");
    assert_eq!(applied_active, b4);

    // 回滚到历史序号 1，生成单调递增序号 4，并验证历史环列表
    let rb = store
        .rollback_to_sequence(1, "patch-rollback-to-1", "ops", "revert to v2 patch")
        .expect("rollback");
    assert_eq!(rb.previous_sequence, 3);
    assert_eq!(rb.restored_from_sequence, 1);
    assert_eq!(rb.new_sequence, 4);
    assert_eq!(rb.snapshot.payload_blake3_hex, p1.payload_blake3_hex);

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.sequence).collect();
    assert_eq!(seqs, vec![1, 2, 3]);

    // 再触发一次回滚至 patch-v2-to-v3（序号 5），验证历史环裁剪掉最旧的序号 1
    let rb2 = store
        .rollback_to_patch_id(
            "patch-v2-to-v3",
            "patch-rollback-to-2",
            "ops",
            "restore seq 2",
        )
        .expect("rollback by patch id");
    assert_eq!(rb2.new_sequence, 5);
    let history_after = store.list_history().expect("list history after prune");
    let seqs_after: Vec<u64> = history_after.iter().map(|s| s.sequence).collect();
    assert_eq!(seqs_after, vec![2, 3, 4]);
}

#[test]
fn protected_profile_core_mod_guards_and_zero_side_effect_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModProfileDeltaPatchStore::open(tmp.path()).expect("open");

    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.core_mod_ids.insert(String::from("ui.base"));
    let p_core_policy = ModProfileDeltaPatchSnapshot::from_baselines(
        "patch-core-policy",
        1,
        "admin",
        "add ui.base to core_mod_ids",
        None,
        &b1,
        &b2,
        BTreeMap::new(),
    )
    .expect("p_core_policy");
    assert_eq!(
        p_core_policy.preflight_audit.verdict,
        ModProfileDeltaPreflightVerdict::Blocked
    );
    store.save_snapshot(&p_core_policy).expect("save");

    // 默认审批拒绝核心 Mod 策略变更
    assert!(matches!(
        store.apply_active_to_baseline(&b1),
        Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
            code: "CORE_MOD_POLICY_CHANGE_BLOCKED",
            ..
        })
    ));

    // 显式放行 allow_core_mod_policy_change 后成功应用
    let opts = ModProfileDeltaApprovalOptions {
        allow_core_mod_policy_change: true,
        ..ModProfileDeltaApprovalOptions::default()
    };
    let applied = store
        .apply_active_to_baseline_with_options(&b1, &opts)
        .expect("approved core policy apply");
    assert_eq!(applied, b2);

    // 基线摘要不匹配时拒绝应用
    let mut tampered_base = b1.clone();
    tampered_base
        .profiles
        .get_mut("arena")
        .expect("arena")
        .description = String::from("diverged description");
    assert!(matches!(
        store.apply_active_to_baseline_with_options(&tampered_base, &opts),
        Err(ModProfileDeltaPatchStoreError::BaselineDigestMismatch { .. })
    ));
}

#[test]
fn multi_level_corruption_quarantine_and_history_fallback_recovery() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModProfileDeltaPatchStore::open_with_config(
        tmp.path(),
        ModProfileDeltaPatchStoreConfig {
            max_history: 4,
            max_quarantine: 2,
            max_payload_bytes: MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        },
    )
    .expect("open");

    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.active_profile_id = String::from("default");
    let mut b3 = b2.clone();
    b3.revision = 3;
    b3.active_profile_id = String::from("arena");

    let p1 = ModProfileDeltaPatchSnapshot::from_baselines(
        "patch-rec-1",
        1,
        "bot",
        "step 1",
        None,
        &b1,
        &b2,
        BTreeMap::new(),
    )
    .expect("p1");
    let p2 = ModProfileDeltaPatchSnapshot::from_baselines(
        "patch-rec-2",
        2,
        "bot",
        "step 2",
        Some(p1.content_blake3_hex.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("p2");

    store.save_snapshot(&p1).expect("save p1");

    // 模拟半写崩溃后严格从 .bak 恢复
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            ModProfileDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModProfileDeltaPatchStoreError::CrashSimulated { .. })
    ));
    let restored_strict = store
        .recover_from_backup_strict()
        .expect("strict recover from backup");
    assert_eq!(restored_strict, p1);

    // 正常保存 p2（此时 p1 进入 history）
    store.save_snapshot(&p2).expect("save p2");

    // 破坏活跃文件与伪造损坏的 .bak，验证降级至历史环最新健康快照 p1 并隔离损坏文件
    fs::write(store.active_path(), b"corrupted active ron").expect("corrupt active");
    fs::write(store.active_backup_path(), b"corrupted backup ron").expect("corrupt bak");

    let safe = store.load_active_safe().expect("safe load from history");
    assert_eq!(safe.snapshot.as_ref(), Some(&p1));
    assert_eq!(
        safe.source,
        Some(ModProfileDeltaPatchRecoverySource::History)
    );
    assert_eq!(safe.recovery.quarantined_files.len(), 2);
    assert_eq!(store.list_quarantine().expect("list quarantine").len(), 2);

    // 再次幂等恢复无新增动作
    let rec_again = store.recover().expect("idempotent recover");
    assert!(!rec_again.had_recovery_actions());
}

#[test]
fn deterministic_codecs_reject_invalid_inputs_and_oversized_files() {
    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.active_profile_id = String::from("default");
    let snap = ModProfileDeltaPatchSnapshot::from_baselines(
        "patch-codec-01",
        1,
        "codec-tester",
        "roundtrip test",
        None,
        &b1,
        &b2,
        BTreeMap::from([
            (String::from("b_note"), String::from("two")),
            (String::from("a_note"), String::from("one")),
        ]),
    )
    .expect("snap");

    let ron = to_canonical_mod_profile_delta_patch_ron(&snap).expect("ron");
    let mut ron_reuse = String::from("stale-buffer");
    to_canonical_mod_profile_delta_patch_ron_into(&snap, &mut ron_reuse).expect("ron into");
    assert_eq!(ron, ron_reuse);
    assert_eq!(
        parse_mod_profile_delta_patch_ron_bytes(ron.as_bytes(), "ron_bytes").expect("parse"),
        snap
    );

    let json = to_canonical_mod_profile_delta_patch_json(&snap).expect("json");
    let mut json_reuse = String::from("stale-json");
    to_canonical_mod_profile_delta_patch_json_into(&snap, &mut json_reuse).expect("json into");
    assert_eq!(json, json_reuse);
    assert_eq!(
        parse_mod_profile_delta_patch_json_bytes(json.as_bytes(), "json_bytes").expect("parse"),
        snap
    );

    // 拒绝重复 JSON 键
    let dup_json = json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        parse_mod_profile_delta_patch_json_str(&dup_json, "dup_json"),
        Err(ModProfileDeltaPatchStoreError::JsonCodec { .. })
    ));

    // 拒绝非法 UTF-8
    assert!(matches!(
        parse_mod_profile_delta_patch_ron_bytes(&[0xff, 0xfe, 0xfd], "bad_utf8"),
        Err(ModProfileDeltaPatchStoreError::InvalidUtf8 { .. })
    ));

    // 拒绝重复 Mod 优先级
    let mut bad_base = baseline_v1();
    bad_base
        .profiles
        .get_mut("arena")
        .expect("arena")
        .mods
        .insert(
            String::from("dup.prio"),
            mk_mod("dup.prio", true, false, 10, "1.0.0"),
        );
    assert!(matches!(
        bad_base.validate(),
        Err(ModProfileDeltaPatchStoreError::DuplicateModPriority { priority: 10, .. })
    ));

    // 拒绝超出 max_payload_bytes 限制的写入
    let tmp = TempDir::new().expect("tempdir");
    let tiny_store = ModProfileDeltaPatchStore::open_with_config(
        tmp.path(),
        ModProfileDeltaPatchStoreConfig {
            max_history: 2,
            max_quarantine: 2,
            max_payload_bytes: 64,
        },
    )
    .expect("tiny store");
    assert!(matches!(
        tiny_store.save_snapshot(&snap),
        Err(ModProfileDeltaPatchStoreError::LimitExceeded {
            field: "encoded_snapshot",
            ..
        })
    ));

    // 拒绝路径穿越 patch_id
    assert!(matches!(
        ModProfileDeltaPatchSnapshot::from_baselines(
            "../escape",
            1,
            "bot",
            "bad id",
            None,
            &b1,
            &b2,
            BTreeMap::new()
        ),
        Err(ModProfileDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            ..
        })
    ));

    // 拒绝 RON 篡改 payload_blake3_hex
    let bad_ron = ron.replacen(&snap.payload_blake3_hex, &"0".repeat(64), 1);
    assert!(matches!(
        parse_mod_profile_delta_patch_ron_str(&bad_ron, "tampered_payload"),
        Err(ModProfileDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}
