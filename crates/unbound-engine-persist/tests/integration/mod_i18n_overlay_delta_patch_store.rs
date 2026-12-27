use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    ModI18nOverlayDeltaApprovalOptions, ModI18nOverlayDeltaAuditStatus, ModI18nOverlayDeltaOpKind,
    ModI18nOverlayDeltaPatchBuildParams, ModI18nOverlayDeltaPatchDiffChangeKind,
    ModI18nOverlayDeltaPatchFaultInjection, ModI18nOverlayDeltaPatchRecoverySource,
    ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStore,
    ModI18nOverlayDeltaPatchStoreConfig, ModI18nOverlayDeltaPatchStoreError,
    ModI18nOverlayEntryDelta, ModI18nOverlayLayerRecord, ModI18nOverlayLockPolicy,
    ModI18nOverlayManifestSnapshot, ModI18nOverlayPolicyDelta, ModI18nOverlayPolicyTargetKind,
    apply_mod_i18n_overlay_delta_patch_to_manifest,
    apply_mod_i18n_overlay_delta_patch_to_manifest_with_options,
    diff_mod_i18n_overlay_delta_patch_snapshots, parse_mod_i18n_overlay_delta_patch_json_bytes,
    parse_mod_i18n_overlay_delta_patch_json_str, parse_mod_i18n_overlay_delta_patch_ron_bytes,
    parse_mod_i18n_overlay_delta_patch_ron_str, to_canonical_mod_i18n_overlay_delta_patch_json,
    to_canonical_mod_i18n_overlay_delta_patch_json_into,
    to_canonical_mod_i18n_overlay_delta_patch_ron,
    to_canonical_mod_i18n_overlay_delta_patch_ron_into,
};

fn make_layer(
    mod_id: &str,
    priority: i32,
    locales: &[(&str, &[(&str, &str)])],
) -> ModI18nOverlayLayerRecord {
    let mut map = BTreeMap::new();
    for &(loc, entries) in locales {
        let mut m = BTreeMap::new();
        for &(k, v) in entries {
            m.insert(k.to_owned(), v.to_owned());
        }
        map.insert(loc.to_owned(), m);
    }
    let Ok(layer) = ModI18nOverlayLayerRecord::new(mod_id, priority, map, "integration test")
    else {
        panic!("valid overlay layer expected");
    };
    layer
}

fn base_manifest() -> ModI18nOverlayManifestSnapshot {
    let ns_policies = BTreeMap::from([
        (
            String::from("core.security"),
            ModI18nOverlayLockPolicy::Immutable,
        ),
        (
            String::from("ui.dialog"),
            ModI18nOverlayLockPolicy::Protected,
        ),
    ]);
    let key_policies = BTreeMap::from([(
        String::from("story.title"),
        ModI18nOverlayLockPolicy::Unlocked,
    )]);
    let contracts = BTreeMap::from([
        (
            String::from("story.greet"),
            BTreeSet::from([String::from("player"), String::from("zone")]),
        ),
        (
            String::from("ui.dialog.confirm"),
            BTreeSet::from([String::from("action")]),
        ),
    ]);
    let Ok(snap) = ModI18nOverlayManifestSnapshot::new(
        1,
        "engine-mod-i18n-v1",
        "en-US",
        [make_layer(
            "mod.story_pack",
            10,
            &[
                (
                    "en-US",
                    &[
                        ("story.title", "Shattered Horizon"),
                        ("story.greet", "Hello {player}, welcome to {zone}!"),
                    ],
                ),
                (
                    "zh-CN",
                    &[
                        ("story.title", "破碎地平线"),
                        ("story.greet", "你好 {player}，欢迎来到 {zone}！"),
                    ],
                ),
            ],
        )],
        ns_policies,
        key_policies,
        contracts,
    ) else {
        panic!("base manifest must build");
    };
    snap
}

#[test]
fn e2e_atomic_save_apply_query_and_duplicate_patch_id_guard() {
    let Ok(temp) = TempDir::new() else {
        panic!("tempdir");
    };
    let Ok(store) = ModI18nOverlayDeltaPatchStore::open(temp.path()) else {
        panic!("open store");
    };
    let base = base_manifest();

    let Ok(target) = ModI18nOverlayManifestSnapshot::new(
        2,
        "engine-mod-i18n-v2",
        "en-US",
        [
            make_layer(
                "mod.story_pack",
                15,
                &[
                    (
                        "en-US",
                        &[
                            ("story.title", "Shattered Horizon: Redux"),
                            ("story.greet", "Greetings {player} in {zone}!"),
                        ],
                    ),
                    (
                        "zh-CN",
                        &[
                            ("story.title", "破碎地平线：重制版"),
                            ("story.greet", "你好 {player}，欢迎来到 {zone}！"),
                        ],
                    ),
                ],
            ),
            make_layer(
                "mod.dlc_nord",
                25,
                &[("ja-JP", &[("story.title", "砕かれた地平線")])],
            ),
        ],
        base.namespace_policies.clone(),
        base.key_policies.clone(),
        base.placeholder_contracts.clone(),
    ) else {
        panic!("target manifest");
    };

    let Ok(patch) = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
        &base,
        &target,
        1,
        1,
        "patch-mod-i18n-001",
        BTreeSet::from([String::from("spec-297"), String::from("mod-overlay")]),
        BTreeMap::from([(String::from("release"), String::from("r1"))]),
    ) else {
        panic!("plan patch");
    };

    let Ok(save_report) = store.save_snapshot(&patch) else {
        panic!("save snapshot");
    };
    assert_eq!(save_report.snapshot_seq, 1);
    assert_eq!(save_report.patch_id, "patch-mod-i18n-001");
    assert_eq!(save_report.payload_blake3_hex, patch.payload_blake3_hex);
    assert_eq!(save_report.content_blake3_hex, patch.content_blake3_hex);

    let Ok(active) = store.load_active() else {
        panic!("load active");
    };
    assert_eq!(active, Some(patch.clone()));

    let Ok(by_id) = store.load_by_patch_id("patch-mod-i18n-001") else {
        panic!("load by patch_id");
    };
    assert_eq!(by_id, patch);

    // 通过存储引擎直接应用激活补丁并验证目标清单摘要一致
    let Ok(applied) = store.apply_active_to_manifest_snapshot(&base, 2) else {
        panic!("apply active");
    };
    assert_eq!(applied.manifest_blake3_hex, target.manifest_blake3_hex);
    assert_eq!(applied.mod_layers, target.mod_layers);

    // 重复 patch_id 与非单调序号均须零副作用拦截
    let Ok(dup_patch) = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
        &base,
        &target,
        2,
        2,
        "patch-mod-i18n-001",
        BTreeSet::new(),
        BTreeMap::new(),
    ) else {
        panic!("dup patch");
    };
    assert!(matches!(
        store.save_snapshot(&dup_patch),
        Err(ModI18nOverlayDeltaPatchStoreError::DuplicatePatchId {
            existing_sequence: 1,
            ..
        })
    ));
    assert!(matches!(
        store.save_snapshot(&patch),
        Err(ModI18nOverlayDeltaPatchStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));
    assert_eq!(store.list_history().map(|v| v.len()), Ok(1));
}

#[test]
fn e2e_unauthorized_locked_namespace_and_placeholder_break_zero_side_effects() {
    let base = base_manifest();

    // 1) 越权修改 Protected 命名空间 (`ui.dialog.confirm`) 与 Immutable 命名空间 (`core.security.eula`)
    let mut protected_layers = base.mod_layers.clone();
    protected_layers
        .get_mut("mod.story_pack")
        .expect("story_pack")
        .locales
        .entry(String::from("en-US"))
        .or_default()
        .insert(
            String::from("ui.dialog.confirm"),
            String::from("Confirm {action}?"),
        );
    let Ok(protected_target) = ModI18nOverlayManifestSnapshot::new(
        2,
        "engine-mod-i18n-protected",
        "en-US",
        protected_layers.into_values(),
        base.namespace_policies.clone(),
        base.key_policies.clone(),
        base.placeholder_contracts.clone(),
    ) else {
        panic!("protected target");
    };

    let Ok(protected_patch) = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
        &base,
        &protected_target,
        1,
        1,
        "patch-protected-override",
        BTreeSet::new(),
        BTreeMap::new(),
    ) else {
        panic!("plan protected");
    };
    assert_eq!(
        protected_patch.preflight_audit.status,
        ModI18nOverlayDeltaAuditStatus::Warning
    );

    // 默认严格模式拦截
    assert!(matches!(
        apply_mod_i18n_overlay_delta_patch_to_manifest(&base, &protected_patch, 2),
        Err(
            ModI18nOverlayDeltaPatchStoreError::LockedOverlayMutationUnapproved {
                policy: ModI18nOverlayLockPolicy::Protected,
                ..
            }
        )
    ));

    // 显式审批 Protected 命名空间后放行
    let approve_ui =
        ModI18nOverlayDeltaApprovalOptions::with_approved_protected_namespaces(["ui.dialog"]);
    let Ok(applied_protected) = apply_mod_i18n_overlay_delta_patch_to_manifest_with_options(
        &base,
        &protected_patch,
        2,
        &approve_ui,
    ) else {
        panic!("approved protected patch should succeed");
    };
    assert_eq!(
        applied_protected.manifest_blake3_hex,
        protected_target.manifest_blake3_hex
    );

    // 2) 越权降级 Immutable 命名空间策略必须被拦截（即使 allow_protected_override=true 也不放行 Immutable）
    let mut downgrade_ns = base.namespace_policies.clone();
    downgrade_ns.insert(
        String::from("core.security"),
        ModI18nOverlayLockPolicy::Unlocked,
    );
    let Ok(downgrade_target) = ModI18nOverlayManifestSnapshot::new(
        2,
        "engine-mod-i18n-downgrade",
        "en-US",
        base.mod_layers.values().cloned(),
        downgrade_ns,
        base.key_policies.clone(),
        base.placeholder_contracts.clone(),
    ) else {
        panic!("downgrade target");
    };
    let Ok(downgrade_patch) = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
        &base,
        &downgrade_target,
        1,
        1,
        "patch-downgrade-immutable",
        BTreeSet::new(),
        BTreeMap::new(),
    ) else {
        panic!("plan downgrade");
    };
    let protected_only = ModI18nOverlayDeltaApprovalOptions {
        allow_protected_override: true,
        ..ModI18nOverlayDeltaApprovalOptions::default()
    };
    assert!(matches!(
        apply_mod_i18n_overlay_delta_patch_to_manifest_with_options(
            &base,
            &downgrade_patch,
            2,
            &protected_only
        ),
        Err(
            ModI18nOverlayDeltaPatchStoreError::LockedOverlayMutationUnapproved {
                policy: ModI18nOverlayLockPolicy::Immutable,
                ..
            }
        )
    ));

    // 3) 构造破坏占位符契约（遗漏 {zone}）的增量补丁，应用阶段必须零副作用拦截
    let Ok(broken_entry) = ModI18nOverlayEntryDelta::new(
        "mod.story_pack",
        "en-US",
        "story.greet",
        ModI18nOverlayDeltaOpKind::Modify,
        Some(String::from("Hello {player}, welcome to {zone}!")),
        Some(String::from("Hello {player}!")),
    ) else {
        panic!("entry delta");
    };
    let Ok(broken_patch) =
        ModI18nOverlayDeltaPatchSnapshot::build(ModI18nOverlayDeltaPatchBuildParams {
            snapshot_seq: 1,
            logical_patch_version: 1,
            patch_id: String::from("patch-broken-placeholder"),
            base_manifest_id: base.manifest_id.clone(),
            target_manifest_id: base.manifest_id.clone(),
            base_default_locale: base.default_locale.clone(),
            target_default_locale: base.default_locale.clone(),
            base_manifest_blake3_hex: base.manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: base.manifest_blake3_hex.clone(),
            layer_deltas: Vec::new(),
            entry_deltas: vec![broken_entry],
            policy_deltas: Vec::new(),
            contract_deltas: Vec::new(),
            extra_audit_findings: Vec::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        })
    else {
        panic!("build broken patch");
    };
    let base_before = base.clone();
    assert!(matches!(
        apply_mod_i18n_overlay_delta_patch_to_manifest(&base, &broken_patch, 2),
        Err(ModI18nOverlayDeltaPatchStoreError::MissingPlaceholder { placeholder, .. })
            if placeholder == "zone"
    ));
    assert_eq!(base, base_before);
}

#[test]
fn e2e_fault_injection_and_multilevel_quarantine_self_healing() {
    let Ok(temp) = TempDir::new() else {
        panic!("tempdir");
    };
    let Ok(store) = ModI18nOverlayDeltaPatchStore::open(temp.path()) else {
        panic!("open store");
    };
    let base = base_manifest();

    let make_patch = |seq: u64, id: &str| {
        ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
            &base,
            &base,
            seq,
            seq,
            id,
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("patch")
    };

    let p1 = make_patch(1, "heal-patch-01");
    let p2 = make_patch(2, "heal-patch-02");
    let p3 = make_patch(3, "heal-patch-03");

    assert!(store.save_snapshot(&p1).is_ok());
    assert!(store.save_snapshot(&p2).is_ok());

    // 1) FailBeforeReplace 与 FailDuringReplaceRollback 保持 p2 完好
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            ModI18nOverlayDeltaPatchFaultInjection::FailBeforeReplace,
        ),
        Err(ModI18nOverlayDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(store.load_active().expect("active"), Some(p2.clone()));

    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            ModI18nOverlayDeltaPatchFaultInjection::FailDuringReplaceRollback,
        ),
        Err(ModI18nOverlayDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(store.load_active().expect("active"), Some(p2.clone()));

    // 2) SimulateHalfWriteCrash 后通过 load_active_safe 自动隔离主文件并从 .bak 恢复 p2
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            ModI18nOverlayDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        ),
        Err(ModI18nOverlayDeltaPatchStoreError::CrashSimulated { .. })
    ));
    let Ok(safe_bak) = store.load_active_safe() else {
        panic!("load_active_safe from bak");
    };
    assert_eq!(safe_bak.snapshot, Some(p2.clone()));
    let Some(rec_bak) = safe_bak.recovery else {
        panic!("expected backup recovery report");
    };
    assert_eq!(
        rec_bak.source,
        ModI18nOverlayDeltaPatchRecoverySource::BackupRestored
    );
    assert_eq!(rec_bak.quarantined_files.len(), 1);

    // 3) 主文件与 .bak 均损坏时，recover() 自动降级到最新有效历史快照（seq=3 在 SimulateHalfWriteCrash 前已写入 history）
    assert!(fs::write(store.active_path(), b"corrupted primary").is_ok());
    assert!(fs::write(store.active_backup_path(), b"corrupted backup").is_ok());
    let Ok(rec_hist) = store.recover() else {
        panic!("recover from history");
    };
    assert_eq!(
        rec_hist.source,
        ModI18nOverlayDeltaPatchRecoverySource::HistoryRestored
    );
    assert_eq!(rec_hist.quarantined_files.len(), 2);
    assert_eq!(
        rec_hist.recovered_summary.as_ref().map(|s| s.snapshot_seq),
        Some(3)
    );

    // 4) 主文件、.bak 与全部历史文件均损坏时，自愈降级为安全空状态
    assert!(fs::write(store.active_path(), b"bad active").is_ok());
    assert!(fs::write(store.active_backup_path(), b"bad bak").is_ok());
    for entry in fs::read_dir(store.history_dir()).expect("read history dir") {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            assert!(fs::write(&path, b"bad history").is_ok());
        }
    }
    let Ok(rec_empty) = store.recover() else {
        panic!("recover to empty");
    };
    assert_eq!(
        rec_empty.source,
        ModI18nOverlayDeltaPatchRecoverySource::DegradedToEmpty
    );
    assert!(rec_empty.recovered_summary.is_none());
    assert_eq!(store.load_active().expect("empty active"), None);
}

#[test]
fn e2e_bounded_history_pruning_rollback_by_seq_and_patch_id_and_structured_diff() {
    let Ok(temp) = TempDir::new() else {
        panic!("tempdir");
    };
    let config = ModI18nOverlayDeltaPatchStoreConfig {
        max_history: 3,
        max_quarantine_files: 8,
    };
    let Ok(store) = ModI18nOverlayDeltaPatchStore::open_with_config(temp.path(), config) else {
        panic!("open configured store");
    };
    let base = base_manifest();

    let mut targets = Vec::new();
    for idx in 1_u64..=4 {
        let Ok(t) = ModI18nOverlayManifestSnapshot::new(
            idx + 1,
            format!("overlay-rev-{idx}"),
            "en-US",
            [make_layer(
                "mod.story_pack",
                10 + idx as i32,
                &[
                    (
                        "en-US",
                        &[
                            ("story.title", &format!("Title v{idx}")),
                            ("story.greet", "Hello {player}, welcome to {zone}!"),
                        ],
                    ),
                    (
                        "zh-CN",
                        &[
                            ("story.title", "破碎地平线"),
                            ("story.greet", "你好 {player}，欢迎来到 {zone}！"),
                        ],
                    ),
                ],
            )],
            base.namespace_policies.clone(),
            base.key_policies.clone(),
            base.placeholder_contracts.clone(),
        ) else {
            panic!("build target {idx}");
        };
        targets.push(t);
    }

    for (i, target) in targets.iter().enumerate() {
        let seq = (i as u64) + 1;
        let Ok(patch) = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
            &base,
            target,
            seq,
            seq,
            format!("hist-patch-{seq:02}"),
            BTreeSet::new(),
            BTreeMap::new(),
        ) else {
            panic!("plan {seq}");
        };
        let Ok(rep) = store.save_snapshot(&patch) else {
            panic!("save {seq}");
        };
        if seq == 4 {
            assert_eq!(rep.pruned_sequences, vec![1]);
        } else {
            assert!(rep.pruned_sequences.is_empty());
        }
    }

    let Ok(hist) = store.list_history() else {
        panic!("list history");
    };
    let seqs: Vec<u64> = hist.iter().map(|s| s.snapshot_seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);
    assert!(matches!(
        store.load_history_sequence(1),
        Err(ModI18nOverlayDeltaPatchStoreError::SnapshotNotFound { sequence: 1 })
    ));

    // 结构化差异对比 seq=2 vs seq=4
    let Ok(diff_2_4) = store.diff_sequences(2, 4) else {
        panic!("diff 2..4");
    };
    assert!(!diff_2_4.is_empty());
    assert!(diff_2_4.target_manifest_changed);
    assert_eq!(diff_2_4.layer_delta_changes.len(), 1);
    assert_eq!(
        diff_2_4.layer_delta_changes[0].change,
        ModI18nOverlayDeltaPatchDiffChangeKind::Modified
    );
    assert_eq!(diff_2_4.entry_delta_changes.len(), 1);
    assert_eq!(diff_2_4.diff_blake3_hex.len(), 64);

    // 按序号回滚至 seq=2（产生 seq=5，裁剪 seq=2）
    let Ok(rb_seq) = store.rollback_to_sequence(2, 5, "rollback-to-seq2") else {
        panic!("rollback by seq");
    };
    assert_eq!(rb_seq.source_sequence, 2);
    assert_eq!(rb_seq.new_sequence, 5);
    assert_eq!(rb_seq.pruned_sequences, vec![2]);

    // 按 patch_id 回滚至 hist-patch-03（产生 seq=6，裁剪 seq=3）
    let Ok(rb_id) = store.rollback_to_patch_id("hist-patch-03", 6, "rollback-to-patch03") else {
        panic!("rollback by patch_id");
    };
    assert_eq!(rb_id.source_patch_id, "hist-patch-03");
    assert_eq!(rb_id.new_sequence, 6);
    assert_eq!(rb_id.pruned_sequences, vec![3]);
    let Ok(Some(active)) = store.load_active() else {
        panic!("load active after rollback");
    };
    assert_eq!(
        active
            .metadata
            .get("rollback_from_patch_id")
            .map(String::as_str),
        Some("hist-patch-03")
    );
}

#[test]
fn e2e_ron_json_roundtrip_into_and_dual_layer_blake3_tamper_rejection() {
    let base = base_manifest();
    let Ok(policy_delta) = ModI18nOverlayPolicyDelta::new(
        ModI18nOverlayPolicyTargetKind::Key,
        "story.boss_intro",
        ModI18nOverlayDeltaOpKind::Add,
        None,
        Some(ModI18nOverlayLockPolicy::Protected),
    ) else {
        panic!("policy delta");
    };
    let Ok(patch) = ModI18nOverlayDeltaPatchSnapshot::build(ModI18nOverlayDeltaPatchBuildParams {
        snapshot_seq: 1,
        logical_patch_version: 1,
        patch_id: String::from("tamper-check-01"),
        base_manifest_id: base.manifest_id.clone(),
        target_manifest_id: base.manifest_id.clone(),
        base_default_locale: base.default_locale.clone(),
        target_default_locale: base.default_locale.clone(),
        base_manifest_blake3_hex: base.manifest_blake3_hex.clone(),
        target_manifest_blake3_hex: base.manifest_blake3_hex.clone(),
        layer_deltas: Vec::new(),
        entry_deltas: Vec::new(),
        policy_deltas: vec![policy_delta],
        contract_deltas: Vec::new(),
        extra_audit_findings: Vec::new(),
        tags: BTreeSet::from([String::from("integrity")]),
        metadata: BTreeMap::from([(String::from("env"), String::from("ci"))]),
    }) else {
        panic!("build patch");
    };

    // RON 与 RON_into 逐字节一致 + bytes 往返
    let Ok(ron_text) = to_canonical_mod_i18n_overlay_delta_patch_ron(&patch) else {
        panic!("ron encode");
    };
    let mut ron_buf = String::from("dirty");
    assert!(to_canonical_mod_i18n_overlay_delta_patch_ron_into(&patch, &mut ron_buf).is_ok());
    assert_eq!(ron_text, ron_buf);
    assert_eq!(
        parse_mod_i18n_overlay_delta_patch_ron_bytes(ron_text.as_bytes(), "ron_bytes"),
        Ok(patch.clone())
    );

    // JSON 与 JSON_into 逐字节一致 + bytes 往返
    let Ok(json_text) = to_canonical_mod_i18n_overlay_delta_patch_json(&patch) else {
        panic!("json encode");
    };
    let mut json_buf = String::from("dirty");
    assert!(to_canonical_mod_i18n_overlay_delta_patch_json_into(&patch, &mut json_buf).is_ok());
    assert_eq!(json_text, json_buf);
    assert_eq!(
        parse_mod_i18n_overlay_delta_patch_json_bytes(json_text.as_bytes(), "json_bytes"),
        Ok(patch.clone())
    );

    // 篡改信封层（仅改 tags 但未重算 content_blake3_hex）必须拦截
    let tampered_envelope = ron_text.replace("\"integrity\"", "\"tampered\"");
    assert!(matches!(
        parse_mod_i18n_overlay_delta_patch_ron_str(&tampered_envelope, "tampered_env"),
        Err(ModI18nOverlayDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    // 篡改载荷层（仅改 payload_blake3_hex 为伪造全 0 摘要）必须拦截
    let fake_digest = "0".repeat(64);
    let tampered_payload = json_text.replace(&patch.payload_blake3_hex, &fake_digest);
    assert!(matches!(
        parse_mod_i18n_overlay_delta_patch_json_str(&tampered_payload, "tampered_payload"),
        Err(ModI18nOverlayDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}

#[test]
fn e2e_input_order_invariance_and_diff_determinism() {
    let base = base_manifest();
    let Ok(e1) = ModI18nOverlayEntryDelta::new(
        "mod.story_pack",
        "en-US",
        "story.title",
        ModI18nOverlayDeltaOpKind::Modify,
        Some(String::from("Shattered Horizon")),
        Some(String::from("Shattered Horizon II")),
    ) else {
        panic!("e1");
    };
    let Ok(e2) = ModI18nOverlayEntryDelta::new(
        "mod.story_pack",
        "zh-CN",
        "story.title",
        ModI18nOverlayDeltaOpKind::Modify,
        Some(String::from("破碎地平线")),
        Some(String::from("破碎地平线 II")),
    ) else {
        panic!("e2");
    };

    let build_with = |entries: Vec<ModI18nOverlayEntryDelta>| {
        ModI18nOverlayDeltaPatchSnapshot::build(ModI18nOverlayDeltaPatchBuildParams {
            snapshot_seq: 1,
            logical_patch_version: 1,
            patch_id: String::from("order-invariant-01"),
            base_manifest_id: base.manifest_id.clone(),
            target_manifest_id: base.manifest_id.clone(),
            base_default_locale: base.default_locale.clone(),
            target_default_locale: base.default_locale.clone(),
            base_manifest_blake3_hex: base.manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: base.manifest_blake3_hex.clone(),
            layer_deltas: Vec::new(),
            entry_deltas: entries,
            policy_deltas: Vec::new(),
            contract_deltas: Vec::new(),
            extra_audit_findings: Vec::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        })
        .expect("build")
    };

    let p_a = build_with(vec![e1.clone(), e2.clone()]);
    let p_b = build_with(vec![e2, e1]);
    assert_eq!(p_a, p_b);
    assert_eq!(p_a.payload_blake3_hex, p_b.payload_blake3_hex);
    assert_eq!(p_a.content_blake3_hex, p_b.content_blake3_hex);
    assert_eq!(
        to_canonical_mod_i18n_overlay_delta_patch_ron(&p_a),
        to_canonical_mod_i18n_overlay_delta_patch_ron(&p_b)
    );
    assert_eq!(
        to_canonical_mod_i18n_overlay_delta_patch_json(&p_a),
        to_canonical_mod_i18n_overlay_delta_patch_json(&p_b)
    );

    let Ok(self_diff) = diff_mod_i18n_overlay_delta_patch_snapshots(&p_a, &p_b) else {
        panic!("self diff");
    };
    assert!(self_diff.is_empty());
}
