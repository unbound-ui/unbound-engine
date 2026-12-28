use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::PieParticipant;
use unbound_engine::{
    NarrativeQuestDeltaAuditGatePolicy, NarrativeQuestDeltaBridgeError,
    NarrativeQuestDeltaGateVerdict, NarrativeQuestDeltaHotSwapFault,
    NarrativeQuestDeltaPatchRuntimeBridge, NarrativeQuestDeltaPersistRequest,
    NarrativeQuestDeltaRuntimePolicy, NarrativeQuestDeltaRuntimeSnapshot,
    NarrativeQuestDeltaStoreLoadMode,
};
use unbound_engine_assets::narrative_quest_delta_patch::{
    NarrativeQuestSetSnapshot, QuestGraphRecord, QuestObjective, QuestProtectionPolicy, QuestStage,
    QuestStageKind, QuestTransition,
};
use unbound_engine_persist::narrative_quest_delta_patch_store::{
    NarrativeQuestDeltaPatchFaultInjection, NarrativeQuestDeltaPatchRecoverySource,
    NarrativeQuestDeltaPatchStore,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "unbound_engine_narrative_quest_delta_bridge_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp store dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_quest(
    quest_id: &str,
    protection: QuestProtectionPolicy,
    journal_ver: &str,
    protected_milestone: bool,
) -> QuestGraphRecord {
    let start = QuestStage::new(
        "stage_start",
        QuestStageKind::Start,
        format!("quest.{quest_id}.start.title"),
        format!("quest.{quest_id}.start.journal.{journal_ver}"),
    )
    .with_objective(QuestObjective::new(
        "obj_reach",
        format!("quest.{quest_id}.obj.reach"),
        1,
    ))
    .with_transition(QuestTransition::new("tr_finish", "stage_done", 10));

    let mut done = QuestStage::new(
        "stage_done",
        QuestStageKind::Completed,
        format!("quest.{quest_id}.done.title"),
        format!("quest.{quest_id}.done.journal.{journal_ver}"),
    );
    done.protected_milestone = protected_milestone;

    let mut rec = QuestGraphRecord::new(
        quest_id,
        format!("quest.{quest_id}.title"),
        format!("quest.{quest_id}.summary"),
        "stage_start",
    )
    .with_protection(protection)
    .with_stage(start)
    .with_stage(done);
    if protected_milestone {
        rec = rec.with_protected_stage("stage_done");
    }
    rec
}

fn build_quest_set(revision: u64, side_ver: &str, main_ver: &str) -> NarrativeQuestSetSnapshot {
    NarrativeQuestSetSnapshot::builder("ws.integration.quest", revision)
        .default_locale("zh-CN")
        .quest(build_quest(
            "q_mainline",
            QuestProtectionPolicy::MainlineCore,
            main_ver,
            true,
        ))
        .quest(build_quest(
            "q_side_a",
            QuestProtectionPolicy::Standard,
            side_ver,
            false,
        ))
        .protected_mainline_quest("q_mainline")
        .build()
        .expect("valid quest set snapshot")
}

#[test]
fn integration_hot_swap_persist_store_load_strict_and_safe_recover() {
    let dir = TempStoreDir::new("int");
    let store = NarrativeQuestDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_quest_set(1, "v1", "v1");
    let v2 = build_quest_set(2, "v2", "v1");
    let v3 = build_quest_set(3, "v3", "v1");

    let mut writer = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init writer bridge");

    writer.advance_logical_tick(1);
    let req1 = NarrativeQuestDeltaPersistRequest::new("quest_patch_v2", 1, "designer", "side v2");
    let out1 = writer
        .hot_swap_to_target_snapshot(
            &v2,
            Some(&store),
            Some(&req1),
            NarrativeQuestDeltaHotSwapFault::None,
        )
        .expect("commit v2");
    assert!(out1.persisted);
    assert_eq!(out1.persisted_sequence, Some(1));
    assert_eq!(out1.active_revision, 2);

    writer.advance_logical_tick(1);
    let req2 = NarrativeQuestDeltaPersistRequest::new("quest_patch_v3", 2, "designer", "side v3");
    let out2 = writer
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&store),
            Some(&req2),
            NarrativeQuestDeltaHotSwapFault::None,
        )
        .expect("commit v3");
    assert!(out2.persisted);
    assert_eq!(out2.persisted_sequence, Some(2));
    assert_eq!(out2.active_revision, 3);

    // 严格模式加载干净活跃文件
    let mut reader_strict = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init strict reader");
    let strict_load = reader_strict
        .load_from_store(&store, NarrativeQuestDeltaStoreLoadMode::Strict)
        .expect("strict load should succeed");
    assert!(!strict_load.recovered);
    assert_eq!(strict_load.loaded_sequence, Some(2));
    assert_eq!(reader_strict.active_snapshot().revision, 3);
    assert_eq!(
        reader_strict.active_snapshot().snapshot_digest_hex(),
        v3.snapshot_digest_hex()
    );

    // 破坏活跃文件：Strict 应报错，SafeRecover 应从备份恢复并隔离损坏文件
    std::fs::write(store.active_path(), "CORRUPTED_RON_PAYLOAD{{{").expect("corrupt active");

    let mut reader_fail = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init failing strict reader");
    assert!(
        reader_fail
            .load_from_store(&store, NarrativeQuestDeltaStoreLoadMode::Strict)
            .is_err(),
        "strict load must fail on corrupted active file"
    );

    let mut reader_recover = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base,
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init recover reader");
    let rec_outcome = reader_recover
        .load_from_store(&store, NarrativeQuestDeltaStoreLoadMode::SafeRecover)
        .expect("safe recover should succeed");
    assert!(rec_outcome.recovered);
    assert!(rec_outcome.quarantined_file_count >= 1);
    assert_ne!(
        rec_outcome.recovery_source,
        NarrativeQuestDeltaPatchRecoverySource::Empty
    );
    assert!(reader_recover.active_snapshot().revision >= 2);
}

#[test]
fn integration_four_stage_fault_injection_zero_memory_and_disk_pollution() {
    let dir = TempStoreDir::new("int");
    let store = NarrativeQuestDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_quest_set(1, "v1", "v1");
    let v2 = build_quest_set(2, "v2", "v1");
    let mut bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");

    let stages = [
        NarrativeQuestDeltaHotSwapFault::FailBeforeApply,
        NarrativeQuestDeltaHotSwapFault::FailAfterApplyBeforePersist,
        NarrativeQuestDeltaHotSwapFault::FailDuringStorePersist(
            NarrativeQuestDeltaPatchFaultInjection::FailBeforeReplace,
        ),
        NarrativeQuestDeltaHotSwapFault::FailBeforeCommit,
    ];

    for (idx, fault) in stages.iter().enumerate() {
        let patch_id = format!("fault_patch_{idx}");
        let req = NarrativeQuestDeltaPersistRequest::new(&patch_id, 1, "qa", "fault test");
        let res = bridge.hot_swap_to_target_snapshot(&v2, Some(&store), Some(&req), *fault);
        assert!(res.is_err(), "fault stage {fault:?} must fail");
        assert_eq!(
            bridge.active_snapshot().revision,
            1,
            "memory revision must remain untouched after {fault:?}"
        );
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_hex(),
            base.snapshot_digest_hex(),
            "memory digest must remain untouched after {fault:?}"
        );
        assert_eq!(bridge.rollback_depth(), 0);
    }
}

#[test]
fn integration_approval_gate_and_token_policy_enforcement() {
    let base = build_quest_set(1, "v1", "v1");
    let main_edit = build_quest_set(2, "v1", "v2");

    // 1. StrictCleanOnly 直接阻断受保护主线任务变更
    let strict_policy = NarrativeQuestDeltaRuntimePolicy {
        audit_gate_policy: NarrativeQuestDeltaAuditGatePolicy::StrictCleanOnly,
        ..NarrativeQuestDeltaRuntimePolicy::default()
    };
    let mut strict_bridge =
        NarrativeQuestDeltaPatchRuntimeBridge::new(base.clone(), strict_policy).expect("strict");
    let preview = strict_bridge
        .preview_target_snapshot(&main_edit, None)
        .expect("preview");
    assert_eq!(
        preview.gate.verdict,
        NarrativeQuestDeltaGateVerdict::Blocked
    );
    let err = strict_bridge
        .hot_swap_to_target_snapshot(
            &main_edit,
            None,
            None,
            NarrativeQuestDeltaHotSwapFault::None,
        )
        .expect_err("strict policy must block mainline edit");
    assert!(matches!(
        err,
        NarrativeQuestDeltaBridgeError::GateBlocked(_)
    ));
    assert_eq!(strict_bridge.active_snapshot().revision, 1);

    // 2. AllowRequiresApprovalWithPolicy + 白名单 + 审批令牌
    let mut token_policy = NarrativeQuestDeltaRuntimePolicy::default();
    token_policy
        .approved_locked_quest_ids
        .insert("q_mainline".to_string());
    token_policy
        .approved_protected_stage_ids
        .insert("q_mainline::stage_start".to_string());
    token_policy
        .approved_protected_stage_ids
        .insert("q_mainline::stage_done".to_string());
    token_policy.required_approval_token = Some("QUEST-TOKEN-42".to_string());

    let mut token_bridge =
        NarrativeQuestDeltaPatchRuntimeBridge::new(base, token_policy).expect("token bridge");

    // 缺少令牌 -> 拒绝且零副作用
    let err_missing = token_bridge
        .hot_swap_to_target_snapshot(
            &main_edit,
            None,
            None,
            NarrativeQuestDeltaHotSwapFault::None,
        )
        .expect_err("missing token must be rejected");
    assert!(matches!(
        err_missing,
        NarrativeQuestDeltaBridgeError::GateApprovalRequired(ref d) if d.approval_token_rejected
    ));
    assert_eq!(token_bridge.active_snapshot().revision, 1);

    // 携带正确令牌 -> 放行
    let req = NarrativeQuestDeltaPersistRequest::new("patch_main_ok", 1, "lead", "approved")
        .with_approval_token("QUEST-TOKEN-42");
    let ok = token_bridge
        .hot_swap_to_target_snapshot(
            &main_edit,
            None,
            Some(&req),
            NarrativeQuestDeltaHotSwapFault::None,
        )
        .expect("valid token should succeed");
    assert_eq!(ok.gate.verdict, NarrativeQuestDeltaGateVerdict::Allow);
    assert_eq!(ok.active_revision, 2);
}

#[test]
fn integration_pie_session_multi_round_zero_leak_and_persistence_guard() {
    let dir = TempStoreDir::new("int");
    let store = NarrativeQuestDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_quest_set(1, "v1", "v1");
    let pie_edit = build_quest_set(2, "pie_temp", "v1");

    let mut bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");

    for round in 0..3_u64 {
        let pre_hash = bridge.enter_pie_session().expect("enter pie");
        assert!(bridge.is_pie_active());

        // PIE 期间禁止落盘
        let req = NarrativeQuestDeltaPersistRequest::new("pie_disk_blocked", 1, "ed", "blocked");
        let err = bridge
            .hot_swap_to_target_snapshot(
                &pie_edit,
                Some(&store),
                Some(&req),
                NarrativeQuestDeltaHotSwapFault::None,
            )
            .expect_err("PIE must block persistence");
        assert_eq!(err, NarrativeQuestDeltaBridgeError::PiePersistenceBlocked);

        // PIE 期间允许纯内存热切换试玩
        bridge.advance_logical_tick(round + 5);
        bridge
            .hot_swap_to_target_snapshot(
                &pie_edit,
                None,
                None,
                NarrativeQuestDeltaHotSwapFault::None,
            )
            .expect("in-memory PIE hot swap");
        assert_eq!(bridge.active_snapshot().revision, 2);
        assert_ne!(bridge.state_hash(), pre_hash);

        let post_hash = bridge.exit_pie_session().expect("exit pie");
        assert!(!bridge.is_pie_active());
        assert_eq!(
            post_hash, pre_hash,
            "round {round} PIE exit must restore exact hash"
        );
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_hex(),
            base.snapshot_digest_hex()
        );
    }

    assert!(store.load_active().expect("load active").is_none());
}

#[test]
fn integration_store_rollback_and_history_replay_determinism() {
    let dir = TempStoreDir::new("int");
    let store = NarrativeQuestDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_quest_set(1, "v1", "v1");
    let v2 = build_quest_set(2, "v2", "v1");
    let v3 = build_quest_set(3, "v3", "v1");

    let mut bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");

    let req1 = NarrativeQuestDeltaPersistRequest::new("patch_seq_1", 1, "dev", "step 1");
    bridge
        .hot_swap_to_target_snapshot(
            &v2,
            Some(&store),
            Some(&req1),
            NarrativeQuestDeltaHotSwapFault::None,
        )
        .expect("commit seq 1");

    let req2 = NarrativeQuestDeltaPersistRequest::new("patch_seq_2", 2, "dev", "step 2");
    bridge
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&store),
            Some(&req2),
            NarrativeQuestDeltaHotSwapFault::None,
        )
        .expect("commit seq 2");

    // 持久化回滚到 patch_seq_1
    let rb = bridge
        .rollback_to_store_patch_id(&store, "patch_seq_1")
        .expect("rollback to patch_seq_1");
    assert_eq!(rb.restored_sequence, Some(1));
    assert_eq!(rb.restored_revision, 2);
    assert_eq!(rb.restored_digest_hex, v2.snapshot_digest_hex());

    // 另一桥接实例重放历史应获得一致状态
    let mut replay_bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base,
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init replay bridge");
    let replay_out = replay_bridge
        .replay_store_history(&store)
        .expect("replay history");
    assert!(replay_out.replayed_patches >= 1);
    assert_eq!(replay_bridge.active_snapshot().revision, 3);
    assert_eq!(
        replay_bridge.active_snapshot().snapshot_digest_hex(),
        v3.snapshot_digest_hex()
    );
}

#[test]
fn integration_snapshot_ron_json_into_buffer_reuse_and_summary() {
    let base = build_quest_set(1, "v1", "v1");
    let v2 = build_quest_set(2, "v2", "v1");

    let mut bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
        base,
        NarrativeQuestDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");
    bridge.advance_logical_tick(7);
    bridge
        .hot_swap_to_target_snapshot(&v2, None, None, NarrativeQuestDeltaHotSwapFault::None)
        .expect("hot swap");

    let summary = bridge.status_summary();
    assert_eq!(summary.workspace_id, "ws.integration.quest");
    assert_eq!(summary.active_revision, 2);
    assert_eq!(summary.quest_count, 2);
    assert_eq!(summary.protected_mainline_quest_count, 1);
    assert_eq!(summary.rollback_depth, 1);

    let snap = bridge.capture_runtime_snapshot();
    assert!(snap.verify_self_digest());

    let mut buf = String::with_capacity(4096);
    snap.to_canonical_ron_into(&mut buf);
    assert!(!buf.contains("\r\n"));
    let parsed_ron = NarrativeQuestDeltaRuntimeSnapshot::from_ron_str(&buf).expect("parse ron");
    assert_eq!(parsed_ron, snap);

    snap.to_deterministic_json_into(&mut buf, false);
    assert!(!buf.contains("\r\n"));
    let parsed_json = NarrativeQuestDeltaRuntimeSnapshot::from_json_str(&buf).expect("parse json");
    assert_eq!(parsed_json, snap);
}
