use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

use tempfile::TempDir;
use unbound_engine_persist::{
    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES, NarrativeDialogueDeltaApprovalOptions,
    NarrativeDialogueDeltaChoice, NarrativeDialogueDeltaGraphRecord, NarrativeDialogueDeltaNode,
    NarrativeDialogueDeltaNodeKind, NarrativeDialogueDeltaPatchBuildParams,
    NarrativeDialogueDeltaPatchDiffChangeKind, NarrativeDialogueDeltaPatchFaultInjection,
    NarrativeDialogueDeltaPatchRecoverySource, NarrativeDialogueDeltaPatchSnapshot,
    NarrativeDialogueDeltaPatchStore, NarrativeDialogueDeltaPatchStoreConfig,
    NarrativeDialogueDeltaPatchStoreError, NarrativeDialogueDeltaPreflightVerdict,
    NarrativeDialogueDeltaProtectionPolicy, NarrativeDialogueSetBaselineSnapshot,
    apply_narrative_dialogue_delta_patch_to_baseline,
    apply_narrative_dialogue_delta_patch_to_baseline_with_options,
    parse_narrative_dialogue_delta_patch_json_bytes, parse_narrative_dialogue_delta_patch_json_str,
    parse_narrative_dialogue_delta_patch_ron_bytes, parse_narrative_dialogue_delta_patch_ron_str,
    to_canonical_narrative_dialogue_delta_patch_json,
    to_canonical_narrative_dialogue_delta_patch_json_into,
    to_canonical_narrative_dialogue_delta_patch_ron,
    to_canonical_narrative_dialogue_delta_patch_ron_into,
};

fn mk_line(
    node_id: &str,
    speaker: Option<&str>,
    next_node_id: &str,
    protected_mainline: bool,
) -> NarrativeDialogueDeltaNode {
    NarrativeDialogueDeltaNode {
        node_id: node_id.to_owned(),
        kind: NarrativeDialogueDeltaNodeKind::Line,
        speaker_id: speaker.map(str::to_owned),
        text_loc_key: format!("narrative.{node_id}.line"),
        next_node_id: Some(next_node_id.to_owned()),
        choices: Vec::new(),
        required_flags: BTreeSet::new(),
        forbidden_flags: BTreeSet::new(),
        set_flags: BTreeSet::new(),
        clear_flags: BTreeSet::new(),
        protected_mainline,
        tags: BTreeSet::from([String::from("spec297")]),
        metadata: BTreeMap::from([(String::from("track"), String::from("persist"))]),
    }
}

fn mk_choice_node(
    node_id: &str,
    choices: Vec<NarrativeDialogueDeltaChoice>,
    protected_mainline: bool,
) -> NarrativeDialogueDeltaNode {
    NarrativeDialogueDeltaNode {
        node_id: node_id.to_owned(),
        kind: NarrativeDialogueDeltaNodeKind::Choice,
        speaker_id: Some(String::from("npc.narrator")),
        text_loc_key: format!("narrative.{node_id}.prompt"),
        next_node_id: None,
        choices,
        required_flags: BTreeSet::new(),
        forbidden_flags: BTreeSet::new(),
        set_flags: BTreeSet::new(),
        clear_flags: BTreeSet::new(),
        protected_mainline,
        tags: BTreeSet::from([String::from("branching")]),
        metadata: BTreeMap::new(),
    }
}

fn mk_end(node_id: &str) -> NarrativeDialogueDeltaNode {
    NarrativeDialogueDeltaNode {
        node_id: node_id.to_owned(),
        kind: NarrativeDialogueDeltaNodeKind::End,
        speaker_id: None,
        text_loc_key: format!("narrative.{node_id}.end"),
        next_node_id: None,
        choices: Vec::new(),
        required_flags: BTreeSet::new(),
        forbidden_flags: BTreeSet::new(),
        set_flags: BTreeSet::new(),
        clear_flags: BTreeSet::new(),
        protected_mainline: false,
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    }
}

fn mk_mainline_graph() -> NarrativeDialogueDeltaGraphRecord {
    let mut c_accept =
        NarrativeDialogueDeltaChoice::new("c.accept", "loc.accept", "n_accept", 10).expect("c1");
    c_accept.set_flags.insert(String::from("flag.accepted"));
    let mut c_decline =
        NarrativeDialogueDeltaChoice::new("c.decline", "loc.decline", "n_end", 20).expect("c2");
    c_decline
        .forbidden_flags
        .insert(String::from("flag.locked"));

    let nodes = BTreeMap::from([
        (
            String::from("n_intro"),
            mk_line("n_intro", Some("npc.elder"), "n_choice", true),
        ),
        (
            String::from("n_choice"),
            mk_choice_node("n_choice", vec![c_accept, c_decline], true),
        ),
        (
            String::from("n_accept"),
            mk_line("n_accept", Some("npc.elder"), "n_end", false),
        ),
        (String::from("n_end"), mk_end("n_end")),
    ]);

    NarrativeDialogueDeltaGraphRecord {
        graph_id: String::from("main.chapter1"),
        display_name: String::from("Chapter 1 Mainline"),
        description: String::from("Core storyline dialogue"),
        protection: NarrativeDialogueDeltaProtectionPolicy::MainlineCore,
        entry_node_id: String::from("n_intro"),
        protected_node_ids: BTreeSet::from([String::from("n_intro")]),
        tags: BTreeSet::from([String::from("mainline")]),
        metadata: BTreeMap::from([(String::from("chapter"), String::from("1"))]),
        nodes,
    }
}

fn mk_side_graph(graph_id: &str, title: &str) -> NarrativeDialogueDeltaGraphRecord {
    let nodes = BTreeMap::from([
        (
            String::from("n_greet"),
            mk_line("n_greet", Some("npc.merchant"), "n_bye", false),
        ),
        (String::from("n_bye"), mk_end("n_bye")),
    ]);
    NarrativeDialogueDeltaGraphRecord {
        graph_id: graph_id.to_owned(),
        display_name: title.to_owned(),
        description: format!("Side quest {graph_id}"),
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        entry_node_id: String::from("n_greet"),
        protected_node_ids: BTreeSet::new(),
        tags: BTreeSet::from([String::from("side")]),
        metadata: BTreeMap::new(),
        nodes,
    }
}

fn baseline_v1() -> NarrativeDialogueSetBaselineSnapshot {
    NarrativeDialogueSetBaselineSnapshot {
        workspace_id: String::from("ws.narrative.e5"),
        revision: 1,
        default_locale: String::from("zh-CN"),
        default_graph_id: String::from("main.chapter1"),
        active_graph_id: String::from("side.market"),
        graphs: BTreeMap::from([
            (String::from("main.chapter1"), mk_mainline_graph()),
            (
                String::from("side.market"),
                mk_side_graph("side.market", "Market Square"),
            ),
        ]),
        protected_mainline_graph_ids: BTreeSet::from([String::from("main.chapter1")]),
    }
}

#[test]
fn end_to_end_save_overwrite_history_pruning_diff_rollback_and_replay() {
    let tmp = TempDir::new().expect("tempdir");
    let store = NarrativeDialogueDeltaPatchStore::open_with_config(
        tmp.path(),
        NarrativeDialogueDeltaPatchStoreConfig {
            max_history: 3,
            max_quarantine: 4,
            max_payload_bytes: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        },
    )
    .expect("open store");

    let b1 = baseline_v1();

    // v1 -> v2: 更新普通支线对话图
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.graphs
        .get_mut("side.market")
        .expect("market")
        .display_name = String::from("Night Market");
    let p1 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-v1-v2",
            sequence: 1,
            author: "writer-a",
            reason: "rename market graph",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::from([(String::from("stage"), String::from("dev"))]),
        },
        &b1,
        &b2,
    )
    .expect("p1");
    assert_eq!(
        p1.preflight_audit.verdict,
        NarrativeDialogueDeltaPreflightVerdict::Approved
    );
    let r1 = store.save_snapshot(&p1).expect("save p1");
    assert_eq!(r1.sequence, 1);
    assert_eq!(r1.archived_previous_sequence, None);

    // v2 -> v3: 新增第二张支线对话图并切换 active_graph_id
    let mut b3 = b2.clone();
    b3.revision = 3;
    b3.graphs.insert(
        String::from("side.harbor"),
        mk_side_graph("side.harbor", "Harbor Docks"),
    );
    b3.active_graph_id = String::from("side.harbor");
    let p2 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-v2-v3",
            sequence: 2,
            author: "writer-b",
            reason: "add harbor dialogue",
            previous_snapshot_blake3_hex: Some(&p1.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &b2,
        &b3,
    )
    .expect("p2");
    let r2 = store.save_snapshot(&p2).expect("save p2");
    assert_eq!(r2.archived_previous_sequence, Some(1));

    // v3 -> v4: 切换默认语言区域
    let mut b4 = b3.clone();
    b4.revision = 4;
    b4.default_locale = String::from("en-US");
    let p3 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-v3-v4",
            sequence: 3,
            author: "loc-lead",
            reason: "switch locale to en-US",
            previous_snapshot_blake3_hex: Some(&p2.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &b3,
        &b4,
    )
    .expect("p3");
    store.save_snapshot(&p3).expect("save p3");

    // v4 -> v5: 删除 side.market 触发历史环裁剪（max_history = 3）
    let mut b5 = b4.clone();
    b5.revision = 5;
    b5.graphs.remove("side.market");
    let p4 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-v4-v5",
            sequence: 4,
            author: "writer-a",
            reason: "retire old market graph",
            previous_snapshot_blake3_hex: Some(&p3.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &b4,
        &b5,
    )
    .expect("p4");
    let r4 = store.save_snapshot(&p4).expect("save p4");
    assert_eq!(r4.archived_previous_sequence, Some(3));
    assert_eq!(r4.pruned_history_entries, 0);

    // v5 -> v6: 再写入一次触发历史文件裁剪（保留 3 个 history + 1 个 active）
    let mut b6 = b5.clone();
    b6.revision = 6;
    b6.graphs
        .get_mut("side.harbor")
        .expect("harbor")
        .display_name = String::from("Harbor Docks Rev2");
    let p5 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-v5-v6",
            sequence: 5,
            author: "writer-b",
            reason: "polish harbor title",
            previous_snapshot_blake3_hex: Some(&p4.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &b5,
        &b6,
    )
    .expect("p5");
    let r5 = store.save_snapshot(&p5).expect("save p5");
    assert_eq!(r5.pruned_history_entries, 1);

    // 序号冲突保护：不允许保存 <= 当前活跃序号的补丁
    let seq_err = store
        .save_snapshot(&p4)
        .expect_err("sequence must increase");
    assert!(matches!(
        seq_err,
        NarrativeDialogueDeltaPatchStoreError::SequenceConflict { .. }
    ));

    // 结构化 Diff：比对 seq 2 与 seq 5
    let diff = store.diff_sequences(2, 5).expect("diff");
    assert_eq!(diff.from_sequence, 2);
    assert_eq!(diff.to_sequence, 5);
    assert!(diff.entries.iter().any(|e| {
        e.scope == "graph"
            && e.key == "side.harbor"
            && e.kind == NarrativeDialogueDeltaPatchDiffChangeKind::Modified
    }));

    // 历史链连续回放：从 b2 出发回放到 b6
    let replayed = store
        .replay_history_onto_baseline(&b2, &NarrativeDialogueDeltaApprovalOptions::default())
        .expect("replay from b2");
    assert_eq!(replayed, b6);

    // 原子回滚到 patch-v2-v3（seq 2）
    let rb = store.rollback_to_patch_id("patch-v2-v3").expect("rollback");
    assert_eq!(rb.restored_sequence, 2);
    assert_eq!(rb.previous_active_sequence, Some(5));
    let active_after_rb = store.load_active().expect("load").expect("some");
    assert_eq!(active_after_rb.patch_id, "patch-v2-v3");
    let applied_b3 = store.apply_active_to_baseline(&b2).expect("apply b2->b3");
    assert_eq!(applied_b3, b3);
}

#[test]
fn protected_mainline_graph_and_node_approval_gates_zero_side_effect() {
    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    // 修改受保护主线图 main.chapter1 并移除受保护节点 n_choice，同时变更受保护主线图策略集合
    let main_graph = b2.graphs.get_mut("main.chapter1").expect("main");
    main_graph.nodes.remove("n_choice");
    main_graph.nodes.remove("n_accept");
    main_graph
        .nodes
        .get_mut("n_intro")
        .expect("intro")
        .next_node_id = Some(String::from("n_end"));
    b2.protected_mainline_graph_ids
        .insert(String::from("side.market"));

    let patch = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-mainline-edit",
            sequence: 1,
            author: "director",
            reason: "refactor chapter 1 flow",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::from([(String::from("approved_by"), String::from("lead"))]),
        },
        &b1,
        &b2,
    )
    .expect("build mainline patch");

    assert_eq!(
        patch.preflight_audit.verdict,
        NarrativeDialogueDeltaPreflightVerdict::RequiresApproval
    );
    assert!(patch.preflight_audit.requires_locked_graph_approval);
    assert!(patch.preflight_audit.requires_protected_node_approval);
    assert!(patch.preflight_audit.requires_mainline_policy_approval);

    // 1. 默认零放行审批被拒绝
    let err = apply_narrative_dialogue_delta_patch_to_baseline(&b1, &patch)
        .expect_err("must require approval");
    assert!(matches!(
        err,
        NarrativeDialogueDeltaPatchStoreError::ApprovalRequired { .. }
    ));

    // 2. 仅允许策略变更仍被锁定图拦截
    let mut opts = NarrativeDialogueDeltaApprovalOptions {
        allow_protected_mainline_policy_change: true,
        ..NarrativeDialogueDeltaApprovalOptions::default()
    };
    assert!(matches!(
        apply_narrative_dialogue_delta_patch_to_baseline_with_options(&b1, &patch, &opts),
        Err(NarrativeDialogueDeltaPatchStoreError::ApprovalRequired { .. })
    ));

    // 3. 放行锁定图但未放行受保护主线节点仍被拦截
    opts.approved_locked_graph_ids
        .insert(String::from("main.chapter1"));
    assert!(matches!(
        apply_narrative_dialogue_delta_patch_to_baseline_with_options(&b1, &patch, &opts),
        Err(NarrativeDialogueDeltaPatchStoreError::ApprovalRequired { .. })
    ));

    // 4. 补全受保护节点（使用作用域格式 graph_id::node_id）后成功应用
    opts.approved_protected_node_ids
        .insert(String::from("main.chapter1::n_choice"));
    let applied = apply_narrative_dialogue_delta_patch_to_baseline_with_options(&b1, &patch, &opts)
        .expect("approved apply");
    assert_eq!(applied, b2);
}

#[test]
fn fault_injection_corruption_quarantine_and_idempotent_recovery() {
    let tmp = TempDir::new().expect("tempdir");
    let store = NarrativeDialogueDeltaPatchStore::open(tmp.path()).expect("open");

    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.default_locale = String::from("ja-JP");
    let p1 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-rec-001",
            sequence: 1,
            author: "ops",
            reason: "v1 to v2",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::new(),
        },
        &b1,
        &b2,
    )
    .expect("p1");
    store.save_snapshot(&p1).expect("save p1");

    let mut b3 = b2.clone();
    b3.revision = 3;
    b3.default_locale = String::from("ko-KR");
    let p2 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-rec-002",
            sequence: 2,
            author: "ops",
            reason: "v2 to v3",
            previous_snapshot_blake3_hex: Some(&p1.content_blake3_hex),
            approval_notes: BTreeMap::new(),
        },
        &b2,
        &b3,
    )
    .expect("p2");

    // 故障 1：FailBeforeReplace，活跃文件必须维持 p1
    let f1 = store
        .save_snapshot_with_fault(
            &p2,
            NarrativeDialogueDeltaPatchFaultInjection::FailBeforeReplace,
        )
        .expect_err("fault 1");
    assert!(matches!(
        f1,
        NarrativeDialogueDeltaPatchStoreError::InjectedFault {
            stage: "FailBeforeReplace"
        }
    ));
    assert_eq!(store.load_active().expect("load"), Some(p1.clone()));

    // 故障 2：FailDuringReplaceRollback，自动回滚维持 p1
    let f2 = store
        .save_snapshot_with_fault(
            &p2,
            NarrativeDialogueDeltaPatchFaultInjection::FailDuringReplaceRollback,
        )
        .expect_err("fault 2");
    assert!(matches!(
        f2,
        NarrativeDialogueDeltaPatchStoreError::InjectedFault {
            stage: "FailDuringReplaceRollback"
        }
    ));
    assert_eq!(store.load_active().expect("load"), Some(p1.clone()));

    // 故障 3：SimulateHalfWriteCrash，活跃文件被截断，.bak 完好
    let f3 = store
        .save_snapshot_with_fault(
            &p2,
            NarrativeDialogueDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        )
        .expect_err("fault 3");
    assert!(matches!(
        f3,
        NarrativeDialogueDeltaPatchStoreError::InjectedFault {
            stage: "SimulateHalfWriteCrash"
        }
    ));
    assert!(
        store.load_active().is_err(),
        "strict load must fail on half-write"
    );

    // 放入残留 .tmp 文件，验证 recover() 清理 + 隔离 + 从 .bak 恢复
    let orphan_tmp = store.root_dir().join("stale_leftover.tmp");
    fs::write(&orphan_tmp, b"partial").expect("write stale tmp");
    let rec = store.recover().expect("recover from backup");
    assert_eq!(
        rec.source,
        NarrativeDialogueDeltaPatchRecoverySource::Backup
    );
    assert_eq!(rec.active_snapshot, Some(p1.clone()));
    assert_eq!(rec.cleaned_temp_files, 1);
    assert_eq!(rec.quarantined_files.len(), 1);
    assert!(!orphan_tmp.exists());

    // 二次调用 recover() 幂等
    let rec2 = store.recover().expect("idempotent recover");
    assert_eq!(
        rec2.source,
        NarrativeDialogueDeltaPatchRecoverySource::Active
    );
    assert_eq!(rec2.cleaned_temp_files, 0);
    assert!(rec2.quarantined_files.is_empty());

    // 保存 p2 后，故意篡改活跃文件且无 .bak，验证 load_active_safe 从历史环自愈至 p1
    store.save_snapshot(&p2).expect("save p2");
    fs::write(store.active_path(), b"corrupted ron payload {{{").expect("corrupt active");
    let safe = store.load_active_safe().expect("safe load from history");
    assert!(safe.recovered);
    assert_eq!(
        safe.source,
        NarrativeDialogueDeltaPatchRecoverySource::History
    );
    assert_eq!(safe.snapshot, Some(p1));
    assert_eq!(store.list_quarantine().expect("list q").len(), 2);
}

#[test]
fn tamper_version_mismatch_and_codec_buffer_reuse_checks() {
    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.active_graph_id = String::from("main.chapter1");
    let snap = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-codec-001",
            sequence: 1,
            author: "qa",
            reason: "verify codecs",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::new(),
        },
        &b1,
        &b2,
    )
    .expect("snap");

    // 缓冲复用往返（RON & JSON）
    let mut ron_buf = String::from("dirty prefix");
    to_canonical_narrative_dialogue_delta_patch_ron_into(&snap, &mut ron_buf).expect("ron into");
    let ron_direct = to_canonical_narrative_dialogue_delta_patch_ron(&snap).expect("ron direct");
    assert_eq!(ron_buf, ron_direct);
    assert_eq!(
        parse_narrative_dialogue_delta_patch_ron_bytes(ron_buf.as_bytes()).expect("ron bytes"),
        snap
    );

    let mut json_buf = String::from("dirty json");
    to_canonical_narrative_dialogue_delta_patch_json_into(&snap, &mut json_buf).expect("json into");
    let json_direct = to_canonical_narrative_dialogue_delta_patch_json(&snap).expect("json direct");
    assert_eq!(json_buf, json_direct);
    assert_eq!(
        parse_narrative_dialogue_delta_patch_json_bytes(json_buf.as_bytes()).expect("json bytes"),
        snap
    );

    // 篡改版本号被拒绝
    let bad_ver = ron_direct.replacen("schema_version: 1", "schema_version: 99", 1);
    assert!(matches!(
        parse_narrative_dialogue_delta_patch_ron_str(&bad_ver),
        Err(
            NarrativeDialogueDeltaPatchStoreError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            }
        )
    ));

    // 篡改 reason 导致外层 content_blake3_hex 校验失败
    let tampered = json_direct.replacen("verify codecs", "tampered text", 1);
    assert!(matches!(
        parse_narrative_dialogue_delta_patch_json_str(&tampered),
        Err(NarrativeDialogueDeltaPatchStoreError::DigestMismatch {
            layer: "content_blake3_hex",
            ..
        })
    ));
}

#[test]
fn concurrent_readers_observe_only_complete_atomic_snapshots() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(NarrativeDialogueDeltaPatchStore::open(tmp.path()).expect("open"));

    let mut prev_baseline = baseline_v1();
    let mut patches = Vec::new();
    let mut prev_hash: Option<String> = None;

    for seq in 1..=8u64 {
        let mut next_baseline = prev_baseline.clone();
        next_baseline.revision = seq + 1;
        next_baseline
            .graphs
            .get_mut("side.market")
            .expect("market")
            .display_name = format!("Market Iteration {seq}");
        let patch_id = format!("patch-conc-{seq:03}");
        let snap = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
            &NarrativeDialogueDeltaPatchBuildParams {
                patch_id: &patch_id,
                sequence: seq,
                author: "concurrent-writer",
                reason: "atomic overwrite boundary test",
                previous_snapshot_blake3_hex: prev_hash.as_deref(),
                approval_notes: BTreeMap::new(),
            },
            &prev_baseline,
            &next_baseline,
        )
        .expect("build concurrent patch");
        prev_hash = Some(snap.content_blake3_hex.clone());
        prev_baseline = next_baseline;
        patches.push(snap);
    }

    store.save_snapshot(&patches[0]).expect("seed first patch");

    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let reader_store = Arc::clone(&store);
        let reader_barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            reader_barrier.wait();
            for _ in 0..24 {
                if let Ok(Some(snap)) = reader_store.load_active() {
                    snap.validate().expect("concurrent read must be valid");
                }
                thread::yield_now();
            }
        }));
    }

    barrier.wait();
    for patch in &patches[1..] {
        store.save_snapshot(patch).expect("atomic save");
    }

    for handle in handles {
        handle.join().expect("reader thread join");
    }

    let final_active = store.load_active().expect("final load").expect("some");
    assert_eq!(final_active.sequence, 8);
    assert_eq!(final_active.patch_id, "patch-conc-008");
}
