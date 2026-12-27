use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES, NarrativeQuestDeltaApprovalOptions,
    NarrativeQuestDeltaGraphRecord, NarrativeQuestDeltaObjective,
    NarrativeQuestDeltaPatchBuildParams, NarrativeQuestDeltaPatchDiffChangeKind,
    NarrativeQuestDeltaPatchFaultInjection, NarrativeQuestDeltaPatchRecoverySource,
    NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStore,
    NarrativeQuestDeltaPatchStoreConfig, NarrativeQuestDeltaPatchStoreError,
    NarrativeQuestDeltaPreflightVerdict, NarrativeQuestDeltaProtectionPolicy,
    NarrativeQuestDeltaStage, NarrativeQuestDeltaStageKind, NarrativeQuestDeltaTransition,
    NarrativeQuestSetBaselineSnapshot, apply_narrative_quest_delta_patch_to_baseline,
    apply_narrative_quest_delta_patch_to_baseline_with_options,
    diff_narrative_quest_delta_patch_snapshots, parse_narrative_quest_delta_patch_json_bytes,
    parse_narrative_quest_delta_patch_json_str, parse_narrative_quest_delta_patch_ron_bytes,
    parse_narrative_quest_delta_patch_ron_str, to_canonical_narrative_quest_delta_patch_json,
    to_canonical_narrative_quest_delta_patch_json_into,
    to_canonical_narrative_quest_delta_patch_ron,
    to_canonical_narrative_quest_delta_patch_ron_into,
};

fn mk_stage(
    stage_id: &str,
    kind: NarrativeQuestDeltaStageKind,
    objectives: Vec<NarrativeQuestDeltaObjective>,
    transitions: Vec<NarrativeQuestDeltaTransition>,
    protected_milestone: bool,
) -> NarrativeQuestDeltaStage {
    NarrativeQuestDeltaStage {
        stage_id: stage_id.to_owned(),
        kind,
        title_loc_key: format!("quest.{stage_id}.title"),
        journal_loc_key: format!("quest.{stage_id}.journal"),
        objectives,
        transitions,
        required_flags: BTreeSet::new(),
        forbidden_flags: BTreeSet::new(),
        set_flags: BTreeSet::new(),
        clear_flags: BTreeSet::new(),
        reward_tags: BTreeSet::new(),
        protected_milestone,
        tags: BTreeSet::from([String::from("spec297")]),
        metadata: BTreeMap::from([(String::from("track"), String::from("persist"))]),
    }
}

fn mk_mainline_quest() -> NarrativeQuestDeltaGraphRecord {
    let mut tr_boss =
        NarrativeQuestDeltaTransition::new("tr.to_boss", "stage.boss", 10).expect("tr_boss");
    tr_boss.set_flags.insert(String::from("flag.met_elder"));

    let mut tr_win =
        NarrativeQuestDeltaTransition::new("tr.win", "stage.complete", 1).expect("tr_win");
    tr_win.required_flags.insert(String::from("flag.met_elder"));
    tr_win.reward_tags.insert(String::from("reward:crown"));

    let tr_fail =
        NarrativeQuestDeltaTransition::new("tr.fail", "stage.failed", 2).expect("tr_fail");

    let start = mk_stage(
        "stage.wake",
        NarrativeQuestDeltaStageKind::Start,
        vec![
            NarrativeQuestDeltaObjective::new("obj.talk_elder", "quest.main.talk_elder", 1)
                .expect("obj"),
        ],
        vec![tr_boss],
        true,
    );
    let boss = mk_stage(
        "stage.boss",
        NarrativeQuestDeltaStageKind::Checkpoint,
        vec![
            NarrativeQuestDeltaObjective::new("obj.defeat_boss", "quest.main.defeat_boss", 1)
                .expect("obj"),
        ],
        vec![tr_win, tr_fail],
        true,
    );
    let complete = mk_stage(
        "stage.complete",
        NarrativeQuestDeltaStageKind::Completed,
        Vec::new(),
        Vec::new(),
        false,
    );
    let failed = mk_stage(
        "stage.failed",
        NarrativeQuestDeltaStageKind::Failed,
        Vec::new(),
        Vec::new(),
        false,
    );

    NarrativeQuestDeltaGraphRecord {
        quest_id: String::from("quest.main_01"),
        title_loc_key: String::from("quest.main_01.title"),
        summary_loc_key: String::from("quest.main_01.summary"),
        protection: NarrativeQuestDeltaProtectionPolicy::MainlineCore,
        entry_stage_id: String::from("stage.wake"),
        protected_stage_ids: BTreeSet::from([String::from("stage.wake")]),
        prerequisite_quest_ids: BTreeSet::new(),
        reward_tags: BTreeSet::from([String::from("reward:act1_clear")]),
        tags: BTreeSet::from([String::from("mainline")]),
        metadata: BTreeMap::from([(String::from("act"), String::from("1"))]),
        stages: BTreeMap::from([
            (String::from("stage.wake"), start),
            (String::from("stage.boss"), boss),
            (String::from("stage.complete"), complete),
            (String::from("stage.failed"), failed),
        ]),
    }
}

fn mk_side_quest(quest_id: &str, count: u32) -> NarrativeQuestDeltaGraphRecord {
    let start = mk_stage(
        "stage.start",
        NarrativeQuestDeltaStageKind::Start,
        vec![
            NarrativeQuestDeltaObjective::new("obj.collect", "quest.side.collect", count)
                .expect("obj"),
        ],
        vec![NarrativeQuestDeltaTransition::new("tr.finish", "stage.done", 1).expect("tr")],
        false,
    );
    let done = mk_stage(
        "stage.done",
        NarrativeQuestDeltaStageKind::Completed,
        Vec::new(),
        Vec::new(),
        false,
    );
    NarrativeQuestDeltaGraphRecord {
        quest_id: quest_id.to_owned(),
        title_loc_key: format!("{quest_id}.title"),
        summary_loc_key: format!("{quest_id}.summary"),
        protection: NarrativeQuestDeltaProtectionPolicy::Standard,
        entry_stage_id: String::from("stage.start"),
        protected_stage_ids: BTreeSet::new(),
        prerequisite_quest_ids: BTreeSet::new(),
        reward_tags: BTreeSet::new(),
        tags: BTreeSet::from([String::from("side")]),
        metadata: BTreeMap::new(),
        stages: BTreeMap::from([
            (String::from("stage.start"), start),
            (String::from("stage.done"), done),
        ]),
    }
}

fn mk_baseline_v1() -> NarrativeQuestSetBaselineSnapshot {
    NarrativeQuestSetBaselineSnapshot {
        workspace_id: String::from("campaign.act1"),
        revision: 1,
        default_locale: String::from("en-US"),
        quests: BTreeMap::from([
            (String::from("quest.main_01"), mk_mainline_quest()),
            (
                String::from("quest.side_herbs"),
                mk_side_quest("quest.side_herbs", 5),
            ),
        ]),
        protected_mainline_quest_ids: BTreeSet::from([String::from("quest.main_01")]),
    }
}

#[test]
fn quest_graph_topology_invariants_reject_invalid_graphs() {
    // 1. 缺失入口阶段
    let mut missing_entry = mk_side_quest("quest.bad_entry", 1);
    missing_entry.entry_stage_id = String::from("stage.missing");
    assert!(matches!(
        missing_entry.validate(),
        Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph { .. })
    ));

    // 2. 悬空转移目标
    let mut dangling = mk_side_quest("quest.dangling", 1);
    dangling
        .stages
        .get_mut("stage.start")
        .expect("start")
        .transitions[0]
        .target_stage_id = String::from("stage.ghost");
    assert!(matches!(
        dangling.validate(),
        Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph { .. })
    ));

    // 3. 不可达孤儿阶段
    let mut orphan = mk_side_quest("quest.orphan", 1);
    orphan.stages.insert(
        String::from("stage.orphan"),
        mk_stage(
            "stage.orphan",
            NarrativeQuestDeltaStageKind::Completed,
            Vec::new(),
            Vec::new(),
            false,
        ),
    );
    assert!(matches!(
        orphan.validate(),
        Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph { .. })
    ));

    // 4. 非终态死胡同
    let mut dead_end = mk_side_quest("quest.dead_end", 1);
    dead_end
        .stages
        .get_mut("stage.start")
        .expect("start")
        .transitions
        .clear();
    assert!(matches!(
        dead_end.validate(),
        Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph { .. })
    ));

    // 5. 无出口强连通环
    let loop_a = mk_stage(
        "stage.a",
        NarrativeQuestDeltaStageKind::Start,
        Vec::new(),
        vec![NarrativeQuestDeltaTransition::new("tr.ab", "stage.b", 1).expect("tr")],
        false,
    );
    let loop_b = mk_stage(
        "stage.b",
        NarrativeQuestDeltaStageKind::Active,
        Vec::new(),
        vec![NarrativeQuestDeltaTransition::new("tr.ba", "stage.a", 1).expect("tr")],
        false,
    );
    let no_exit_cycle = NarrativeQuestDeltaGraphRecord {
        quest_id: String::from("quest.cycle"),
        title_loc_key: String::from("quest.cycle.title"),
        summary_loc_key: String::from("quest.cycle.summary"),
        protection: NarrativeQuestDeltaProtectionPolicy::Standard,
        entry_stage_id: String::from("stage.a"),
        protected_stage_ids: BTreeSet::new(),
        prerequisite_quest_ids: BTreeSet::new(),
        reward_tags: BTreeSet::new(),
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
        stages: BTreeMap::from([
            (String::from("stage.a"), loop_a),
            (String::from("stage.b"), loop_b),
        ]),
    };
    assert!(matches!(
        no_exit_cycle.validate(),
        Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph { .. })
    ));

    // 6. 互斥标记冲突（required_flags 与 forbidden_flags 重叠）
    let mut bad_flags = mk_side_quest("quest.bad_flags", 1);
    let stage = bad_flags.stages.get_mut("stage.start").expect("start");
    stage.required_flags.insert(String::from("flag.conflict"));
    stage.forbidden_flags.insert(String::from("flag.conflict"));
    assert!(matches!(
        bad_flags.validate(),
        Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph { .. })
    ));
}

#[test]
fn atomic_save_audit_chain_history_ring_rollback_diff_and_replay() {
    let dir = TempDir::new().expect("tempdir");
    let config = NarrativeQuestDeltaPatchStoreConfig {
        max_history: 3,
        max_quarantine: 4,
        max_payload_bytes: NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    };
    let store = NarrativeQuestDeltaPatchStore::open_with_config(dir.path(), config).expect("open");

    let v1 = mk_baseline_v1();

    // Patch 1: 更新支线任务计数并修改默认语言
    let mut v2 = v1.clone();
    v2.revision = 2;
    v2.default_locale = String::from("zh-CN");
    v2.quests
        .get_mut("quest.side_herbs")
        .expect("side")
        .stages
        .get_mut("stage.start")
        .expect("start")
        .objectives[0]
        .required_count = 8;

    let p1 = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_001",
            sequence: 1,
            author: "designer_a",
            reason: "adjust side quest herb count and locale",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::new(),
        },
        &v1,
        &v2,
    )
    .expect("p1");
    assert_eq!(
        p1.preflight_audit.verdict,
        NarrativeQuestDeltaPreflightVerdict::Clean
    );

    let r1 = store.save_snapshot(&p1).expect("save p1");
    assert_eq!(r1.sequence, 1);
    assert_eq!(r1.archived_previous_sequence, None);

    // 审计链前驱摘要不匹配必须拒绝
    let mut v3 = v2.clone();
    v3.revision = 3;
    v3.quests.insert(
        String::from("quest.side_ore"),
        mk_side_quest("quest.side_ore", 3),
    );
    let bad_prev = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_002_bad",
            sequence: 2,
            author: "designer_b",
            reason: "wrong previous hash",
            previous_snapshot_blake3_hex: Some(&"a".repeat(64)),
            approval_notes: BTreeMap::new(),
        },
        &v2,
        &v3,
    )
    .expect("bad_prev");
    assert!(matches!(
        store.save_snapshot(&bad_prev),
        Err(NarrativeQuestDeltaPatchStoreError::SequenceConflict { .. })
    ));

    // Patch 2: 正常追加新支线任务
    let p2 = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_002",
            sequence: 2,
            author: "designer_b",
            reason: "add side ore quest",
            previous_snapshot_blake3_hex: Some(&p1.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &v2,
        &v3,
    )
    .expect("p2");
    let r2 = store.save_snapshot(&p2).expect("save p2");
    assert_eq!(r2.archived_previous_sequence, Some(1));

    // Patch 3: 移除旧支线任务
    let mut v4 = v3.clone();
    v4.revision = 4;
    v4.quests.remove("quest.side_herbs");
    let p3 = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_003",
            sequence: 3,
            author: "designer_c",
            reason: "retire herbs side quest",
            previous_snapshot_blake3_hex: Some(&p2.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &v3,
        &v4,
    )
    .expect("p3");
    store.save_snapshot(&p3).expect("save p3");

    // 序号倒退冲突必须拒绝
    assert!(matches!(
        store.save_snapshot(&p2),
        Err(NarrativeQuestDeltaPatchStoreError::SequenceConflict { .. })
    ));

    // 历史链安全回放合并：从 v1 连续回放 p1 -> p2 -> p3 得到 v4
    let replayed = store
        .replay_history_onto_baseline(&v1, &NarrativeQuestDeltaApprovalOptions::default())
        .expect("replay");
    assert_eq!(replayed, v4);
    assert_eq!(replayed.compute_blake3_hex(), v4.compute_blake3_hex());

    // 结构化 Diff
    let diff_1_3 = store.diff_sequences(1, 3).expect("diff");
    let direct_diff = diff_narrative_quest_delta_patch_snapshots(&p1, &p3);
    assert_eq!(diff_1_3, direct_diff);
    assert!(diff_1_3.entries.iter().any(|e| {
        e.target_key == "quest:quest.side_herbs"
            && e.change_kind == NarrativeQuestDeltaPatchDiffChangeKind::Modified
    }));

    // 按序号与按 patch_id 回滚
    let rb_seq = store.rollback_to_sequence(1).expect("rollback seq 1");
    assert_eq!(rb_seq.restored_sequence, 1);
    assert_eq!(rb_seq.previous_active_sequence, Some(3));
    assert_eq!(
        store.load_active().expect("load").expect("some").patch_id,
        "quest_patch_001"
    );

    let rb_id = store
        .rollback_to_patch_id("quest_patch_002")
        .expect("rollback patch_id");
    assert_eq!(rb_id.restored_patch_id, "quest_patch_002");
    assert_eq!(rb_id.restored_sequence, 2);
}

#[test]
fn fault_injection_quarantine_cap_and_multi_tier_idempotent_recovery() {
    let dir = TempDir::new().expect("tempdir");
    let config = NarrativeQuestDeltaPatchStoreConfig {
        max_history: 4,
        max_quarantine: 2,
        max_payload_bytes: NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    };
    let store = NarrativeQuestDeltaPatchStore::open_with_config(dir.path(), config).expect("open");

    let v1 = mk_baseline_v1();
    let mut v2 = v1.clone();
    v2.revision = 2;
    v2.quests
        .get_mut("quest.side_herbs")
        .expect("side")
        .tags
        .insert(String::from("v2"));
    let p1 = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_001",
            sequence: 1,
            author: "dev",
            reason: "v1->v2",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::new(),
        },
        &v1,
        &v2,
    )
    .expect("p1");
    store.save_snapshot(&p1).expect("save p1");

    let mut v3 = v2.clone();
    v3.revision = 3;
    v3.quests
        .get_mut("quest.side_herbs")
        .expect("side")
        .tags
        .insert(String::from("v3"));
    let p2 = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_002",
            sequence: 2,
            author: "dev",
            reason: "v2->v3",
            previous_snapshot_blake3_hex: Some(&p1.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &v2,
        &v3,
    )
    .expect("p2");

    // 1. FailBeforeReplace: 活跃文件保持 p1 完好
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            NarrativeQuestDeltaPatchFaultInjection::FailBeforeReplace
        ),
        Err(NarrativeQuestDeltaPatchStoreError::InjectedFault {
            stage: "FailBeforeReplace"
        })
    ));
    assert_eq!(store.load_active().expect("load"), Some(p1.clone()));

    // 2. FailDuringReplaceRollback: 自动回滚保持 p1 完好
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            NarrativeQuestDeltaPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(NarrativeQuestDeltaPatchStoreError::InjectedFault {
            stage: "FailDuringReplaceRollback"
        })
    ));
    assert_eq!(store.load_active().expect("load"), Some(p1.clone()));

    // 3. SimulateHalfWriteCrash -> 残留 .tmp + 损坏 active + 完好 .bak -> recover 从 Backup 自愈
    fs::write(store.root_dir().join("stale_orphan.tmp"), b"orphan").expect("write stale tmp");
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            NarrativeQuestDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(NarrativeQuestDeltaPatchStoreError::InjectedFault {
            stage: "SimulateHalfWriteCrash"
        })
    ));
    assert!(store.load_active().is_err());

    let rec1 = store.recover().expect("recover 1");
    assert_eq!(rec1.source, NarrativeQuestDeltaPatchRecoverySource::Backup);
    assert_eq!(rec1.active_snapshot.as_ref(), Some(&p1));
    assert_eq!(rec1.cleaned_temp_files, 1);
    assert_eq!(rec1.quarantined_files.len(), 1);

    // 幂等二次 recover：直接命中 Active，不新增隔离文件
    let rec2 = store.recover().expect("recover 2");
    assert_eq!(rec2.source, NarrativeQuestDeltaPatchRecoverySource::Active);
    assert!(rec2.quarantined_files.is_empty());

    // 4. 保存 p2 后同时破坏 active 与 .bak -> load_active_safe 自动从 History 恢复 p1 并受 max_quarantine=2 约束
    store.save_snapshot(&p2).expect("save p2");
    fs::write(store.active_path(), b"corrupt_active_bytes").expect("corrupt active");
    fs::write(store.backup_path(), b"corrupt_backup_bytes").expect("corrupt backup");

    let safe = store.load_active_safe().expect("safe load");
    assert!(safe.recovered);
    assert_eq!(safe.source, NarrativeQuestDeltaPatchRecoverySource::History);
    assert_eq!(safe.snapshot.as_ref(), Some(&p1));
    assert!(store.list_quarantine().expect("list q").len() <= 2);
}

#[test]
fn protected_mainline_quest_and_stage_approval_gates_reject_with_zero_side_effects() {
    let v1 = mk_baseline_v1();

    // 场景 A：修改主线核心任务并移除受保护里程碑阶段 stage.boss + 移出 protected_mainline_quest_ids
    let mut v2 = v1.clone();
    v2.revision = 2;
    let main_q = v2.quests.get_mut("quest.main_01").expect("main");
    main_q.protection = NarrativeQuestDeltaProtectionPolicy::Standard;
    main_q.stages.remove("stage.boss");
    main_q.stages.remove("stage.failed");
    main_q
        .stages
        .get_mut("stage.wake")
        .expect("wake")
        .transitions[0]
        .target_stage_id = String::from("stage.complete");
    v2.protected_mainline_quest_ids.remove("quest.main_01");

    let patch = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_protected_001",
            sequence: 1,
            author: "lead_writer",
            reason: "refactor mainline quest boss milestone",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::from([(String::from("approver"), String::from("director"))]),
        },
        &v1,
        &v2,
    )
    .expect("patch");

    assert_eq!(
        patch.preflight_audit.verdict,
        NarrativeQuestDeltaPreflightVerdict::RequiresApproval
    );
    assert!(patch.preflight_audit.requires_approval);
    assert!(patch.preflight_audit.locked_quest_mutations >= 1);
    assert!(patch.preflight_audit.protected_stage_mutations >= 1);
    assert_eq!(patch.preflight_audit.protected_mainline_policy_changes, 1);

    // 默认零放行策略必须拒绝
    let v1_before_digest = v1.compute_blake3_hex();
    assert!(matches!(
        apply_narrative_quest_delta_patch_to_baseline(&v1, &patch),
        Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired { .. })
    ));
    assert_eq!(v1.compute_blake3_hex(), v1_before_digest);

    // 仅放行主线任务但未放行受保护阶段 -> 仍拒绝
    let mut opts = NarrativeQuestDeltaApprovalOptions::default();
    opts.approved_locked_quest_ids
        .insert(String::from("quest.main_01"));
    assert!(matches!(
        apply_narrative_quest_delta_patch_to_baseline_with_options(&v1, &patch, &opts),
        Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired { target, .. })
            if target.starts_with("quest.main_01::")
    ));

    // 放行具体受保护阶段（quest_id::stage_id）但未放行策略变更 -> 仍拒绝
    opts.approved_protected_stage_ids
        .insert(String::from("quest.main_01::stage.boss"));
    opts.approved_protected_stage_ids
        .insert(String::from("quest.main_01::stage.wake"));
    assert!(matches!(
        apply_narrative_quest_delta_patch_to_baseline_with_options(&v1, &patch, &opts),
        Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired { .. })
    ));

    // 全部显式放行后成功应用并得到目标基线
    opts.allow_protected_mainline_policy_change = true;
    let applied = apply_narrative_quest_delta_patch_to_baseline_with_options(&v1, &patch, &opts)
        .expect("approved apply");
    assert_eq!(applied, v2);
    assert_eq!(
        applied.compute_blake3_hex(),
        patch.target_snapshot_blake3_hex
    );

    // allow_all() 同样可以通过
    let applied_all = apply_narrative_quest_delta_patch_to_baseline_with_options(
        &v1,
        &patch,
        &NarrativeQuestDeltaApprovalOptions::allow_all(),
    )
    .expect("allow_all apply");
    assert_eq!(applied_all, v2);
}

#[test]
fn canonical_ron_and_strict_json_roundtrip_and_buffer_reuse() {
    let v1 = mk_baseline_v1();
    let mut v2 = v1.clone();
    v2.revision = 2;
    v2.quests.insert(
        String::from("quest.side_ruins"),
        mk_side_quest("quest.side_ruins", 3),
    );
    let snap = NarrativeQuestDeltaPatchSnapshot::from_baselines(
        &NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_codec_001",
            sequence: 1,
            author: "codec_tester",
            reason: "verify canonical RON & strict JSON",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::from([(String::from("env"), String::from("ci"))]),
        },
        &v1,
        &v2,
    )
    .expect("snap");

    // 1. RON 缓冲复用与 CRLF 容错读取
    let mut ron_buf = String::from("dirty_prefix_to_be_cleared");
    to_canonical_narrative_quest_delta_patch_ron_into(&snap, &mut ron_buf).expect("ron_into");
    let ron_direct = to_canonical_narrative_quest_delta_patch_ron(&snap).expect("ron");
    assert_eq!(ron_buf, ron_direct);
    assert!(!ron_buf.contains('\r'));
    assert!(ron_buf.ends_with('\n'));
    assert_eq!(
        parse_narrative_quest_delta_patch_ron_bytes(ron_buf.as_bytes()).expect("ron bytes"),
        snap
    );
    let crlf_ron = ron_buf.replace('\n', "\r\n");
    assert_eq!(
        parse_narrative_quest_delta_patch_ron_str(&crlf_ron).expect("crlf ron"),
        snap
    );

    // 2. JSON 缓冲复用与严格校验（拒绝未知字段、重复键、浮点数、负数、尾随字符）
    let mut json_buf = String::from("dirty_prefix_to_be_cleared");
    to_canonical_narrative_quest_delta_patch_json_into(&snap, &mut json_buf).expect("json_into");
    let json_direct = to_canonical_narrative_quest_delta_patch_json(&snap).expect("json");
    assert_eq!(json_buf, json_direct);
    assert!(!json_buf.contains('\r'));
    assert!(json_buf.ends_with('\n'));
    assert_eq!(
        parse_narrative_quest_delta_patch_json_bytes(json_buf.as_bytes()).expect("json bytes"),
        snap
    );

    let unknown_field = json_buf.replacen("\"sequence\":1,", "\"sequence\":1,\"extra\":42,", 1);
    assert!(parse_narrative_quest_delta_patch_json_str(&unknown_field).is_err());

    let dup_key = json_buf.replacen("\"sequence\":1,", "\"sequence\":1,\"sequence\":1,", 1);
    assert!(parse_narrative_quest_delta_patch_json_str(&dup_key).is_err());

    let float_val = json_buf.replacen("\"sequence\":1,", "\"sequence\":1.0,", 1);
    assert!(parse_narrative_quest_delta_patch_json_str(&float_val).is_err());

    let sci_val = json_buf.replacen("\"sequence\":1,", "\"sequence\":1e2,", 1);
    assert!(parse_narrative_quest_delta_patch_json_str(&sci_val).is_err());

    let neg_val = json_buf.replacen("\"sequence\":1,", "\"sequence\":-1,", 1);
    assert!(parse_narrative_quest_delta_patch_json_str(&neg_val).is_err());

    let trailing = format!("{json_buf} trailing");
    assert!(parse_narrative_quest_delta_patch_json_str(&trailing).is_err());
}
