//! 叙事对话增量补丁运行时热切换与 PIE 隔离桥接器端到端集成测试（Spec #297）。

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::narrative_dialogue_delta_patch_runtime_bridge::{
    NARRATIVE_DIALOGUE_DELTA_BRIDGE_PARTICIPANT_NAME, NarrativeDialogueDeltaAuditGatePolicy,
    NarrativeDialogueDeltaBridgeError, NarrativeDialogueDeltaEventKind,
    NarrativeDialogueDeltaGateVerdict, NarrativeDialogueDeltaHotSwapFault,
    NarrativeDialogueDeltaPatchRuntimeBridge, NarrativeDialogueDeltaPersistRequest,
    NarrativeDialogueDeltaRuntimeDiagnosticCode, NarrativeDialogueDeltaRuntimePolicy,
    NarrativeDialogueDeltaRuntimeSnapshot, NarrativeDialogueDeltaStoreLoadMode,
    NarrativeDialogueDeltaTxStatus,
};
use unbound_engine_assets::narrative_dialogue_delta_patch::{
    NarrativeDialogueChoice, NarrativeDialogueGraphRecord, NarrativeDialogueNode,
    NarrativeDialogueNodeKind, NarrativeDialogueProtectionPolicy, NarrativeDialogueSetSnapshot,
    plan_narrative_dialogue_delta,
};
use unbound_engine_core::PieParticipant;
use unbound_engine_persist::narrative_dialogue_delta_patch_store::{
    NarrativeDialogueDeltaPatchBuildParams, NarrativeDialogueDeltaPatchFaultInjection,
    NarrativeDialogueDeltaPatchRecoverySource, NarrativeDialogueDeltaPatchSnapshot,
    NarrativeDialogueDeltaPatchStore,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "unbound_engine_narrative_dialogue_delta_bridge_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp store dir");
        Self { path }
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_mainline_graph(intro_key: &str, keep_protected_mid: bool) -> NarrativeDialogueGraphRecord {
    let mut intro =
        NarrativeDialogueNode::new("n_main_intro", NarrativeDialogueNodeKind::Line, intro_key)
            .with_speaker("npc_chronicle")
            .with_next_node(if keep_protected_mid {
                "n_main_oath"
            } else {
                "n_main_end"
            });
    intro.protected_mainline = true;

    let end = NarrativeDialogueNode::new(
        "n_main_end",
        NarrativeDialogueNodeKind::End,
        "dlg.mainline.end",
    );

    let mut graph =
        NarrativeDialogueGraphRecord::new("g_mainline_act1", "Mainline Act 1", "n_main_intro")
            .with_description("Protected mainline opening sequence")
            .with_protection(NarrativeDialogueProtectionPolicy::MainlineCore)
            .with_protected_node("n_main_intro")
            .with_node(intro)
            .with_node(end);

    if keep_protected_mid {
        let mut oath = NarrativeDialogueNode::new(
            "n_main_oath",
            NarrativeDialogueNodeKind::Choice,
            "dlg.mainline.oath",
        )
        .with_speaker("npc_chronicle")
        .with_choice(
            NarrativeDialogueChoice::new("c_accept", "dlg.mainline.oath.accept", "n_main_end", 0)
                .with_set_flag("f_oath_taken"),
        );
        oath.protected_mainline = true;
        graph = graph.with_protected_node("n_main_oath").with_node(oath);
    }
    graph
}

fn build_side_graph(
    graph_id: &str,
    display_name: &str,
    text_key: &str,
    protect_entry: bool,
) -> NarrativeDialogueGraphRecord {
    let mut entry =
        NarrativeDialogueNode::new("n_entry", NarrativeDialogueNodeKind::Line, text_key)
            .with_speaker("npc_innkeeper")
            .with_next_node("n_exit");
    entry.protected_mainline = protect_entry;

    let exit =
        NarrativeDialogueNode::new("n_exit", NarrativeDialogueNodeKind::End, "dlg.side.exit");

    let mut graph = NarrativeDialogueGraphRecord::new(graph_id, display_name, "n_entry")
        .with_description("Mutable side dialogue graph")
        .with_protection(NarrativeDialogueProtectionPolicy::Standard)
        .with_node(entry)
        .with_node(exit);
    if protect_entry {
        graph = graph.with_protected_node("n_entry");
    }
    graph
}

fn build_baseline_snapshot(revision: u64) -> NarrativeDialogueSetSnapshot {
    NarrativeDialogueSetSnapshot::builder("ws-dialogue-int", revision)
        .default_locale("en-US")
        .default_graph_id("g_mainline_act1")
        .active_graph_id("g_side_market")
        .graph(build_mainline_graph("dlg.mainline.intro.v1", true))
        .graph(build_side_graph(
            "g_side_market",
            "Market Side Quest",
            "dlg.side.market.v1",
            false,
        ))
        .protected_mainline_graph("g_mainline_act1")
        .build()
        .expect("build baseline snapshot")
}

fn build_side_v2_snapshot() -> NarrativeDialogueSetSnapshot {
    let base = build_baseline_snapshot(1);
    NarrativeDialogueSetSnapshot::builder("ws-dialogue-int", 2)
        .default_locale("en-US")
        .default_graph_id("g_mainline_act1")
        .active_graph_id("g_side_market")
        .graph(
            base.graphs
                .get("g_mainline_act1")
                .expect("mainline")
                .clone(),
        )
        .graph(build_side_graph(
            "g_side_market",
            "Market Side Quest v2",
            "dlg.side.market.v2",
            false,
        ))
        .protected_mainline_graph("g_mainline_act1")
        .build()
        .expect("build v2 snapshot")
}

fn build_side_v3_snapshot() -> NarrativeDialogueSetSnapshot {
    let v2 = build_side_v2_snapshot();
    NarrativeDialogueSetSnapshot::builder("ws-dialogue-int", 3)
        .default_locale("zh-CN")
        .default_graph_id("g_mainline_act1")
        .active_graph_id("g_side_harbor")
        .graph(v2.graphs.get("g_mainline_act1").expect("mainline").clone())
        .graph(v2.graphs.get("g_side_market").expect("market").clone())
        .graph(build_side_graph(
            "g_side_harbor",
            "Harbor Side Quest",
            "dlg.side.harbor.v1",
            false,
        ))
        .protected_mainline_graph("g_mainline_act1")
        .build()
        .expect("build v3 snapshot")
}

#[test]
fn integration_preview_hot_swap_persist_and_rollback_by_sequence_and_patch_id() {
    let dir = TempStoreDir::new("hotswap_rollback");
    let store = NarrativeDialogueDeltaPatchStore::open(&dir.path).expect("open store");

    let base = build_baseline_snapshot(1);
    let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");
    bridge.advance_logical_tick(10);

    // 1. Dry-run preview v2 (zero side effects)
    let v2 = build_side_v2_snapshot();
    let pre_preview_hash = bridge.runtime_state_digest_blake3();
    let (patch_v2, preview_v2) = bridge
        .preview_target_snapshot(&v2)
        .expect("dry-run preview v2");
    assert!(preview_v2.gate_decision.is_allowed());
    assert!(!preview_v2.would_be_no_op);
    assert_eq!(
        preview_v2.projected_snapshot_digest_hex.as_deref(),
        Some(v2.snapshot_digest_hex().as_str())
    );
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_preview_hash);
    assert_eq!(bridge.active_asset_snapshot().revision, 1);

    // 2. Apply & persist v2 (seq=1)
    let req1 = NarrativeDialogueDeltaPersistRequest::new(
        &store,
        "patch-dlg-v2",
        1,
        "writer-alice",
        "update market dialogue lines",
    )
    .with_approval_note("ticket", "SPEC-297");
    let out1 = bridge
        .apply_asset_patch(
            &patch_v2,
            Some(&req1),
            NarrativeDialogueDeltaHotSwapFault::None,
        )
        .expect("apply & persist v2");
    assert_eq!(out1.tx.status, NarrativeDialogueDeltaTxStatus::Committed);
    assert!(out1.tx.persisted_to_store);
    assert_eq!(bridge.active_store_sequence(), Some(1));
    assert_eq!(bridge.active_patch_id(), Some("patch-dlg-v2"));
    assert_eq!(bridge.active_asset_snapshot().revision, 2);

    // 3. Apply & persist v3 (seq=2)
    let v3 = build_side_v3_snapshot();
    let req2 = NarrativeDialogueDeltaPersistRequest::new(
        &store,
        "patch-dlg-v3",
        2,
        "writer-bob",
        "add harbor side quest and switch locale",
    );
    let out2 = bridge
        .hot_swap_to_target_snapshot(&v3, Some(&req2), NarrativeDialogueDeltaHotSwapFault::None)
        .expect("apply & persist v3");
    assert_eq!(out2.tx.status, NarrativeDialogueDeltaTxStatus::Committed);
    assert_eq!(bridge.active_store_sequence(), Some(2));
    assert_eq!(
        bridge.active_asset_snapshot().active_graph_id,
        "g_side_harbor"
    );
    assert_eq!(bridge.active_asset_snapshot().default_locale, "zh-CN");
    assert_eq!(bridge.rollback_depth(), 2);

    // 4. Local inverse-patch rollback restores v2 in memory
    let local_rb = bridge
        .rollback_last_transaction()
        .expect("local inverse rollback");
    assert_eq!(
        local_rb.restored_snapshot_digest_hex,
        v2.snapshot_digest_hex()
    );
    assert_eq!(bridge.active_asset_snapshot().revision, 2);
    assert_eq!(bridge.rollback_depth(), 1);

    // 5. Rollback store & runtime to sequence 1
    let seq_rb = bridge
        .rollback_to_store_sequence(&store, 1)
        .expect("rollback to seq 1");
    assert_eq!(seq_rb.target_store_sequence, Some(1));
    assert_eq!(seq_rb.target_patch_id.as_deref(), Some("patch-dlg-v2"));
    assert_eq!(
        seq_rb.restored_snapshot_digest_hex,
        v2.snapshot_digest_hex()
    );
    assert_eq!(bridge.active_asset_snapshot().revision, 2);
    assert_eq!(
        store
            .load_active()
            .expect("load active")
            .expect("active")
            .sequence,
        1
    );

    // 6. Rollback store & runtime by patch_id to patch-dlg-v3
    let id_rb = bridge
        .rollback_to_store_patch_id(&store, "patch-dlg-v3")
        .expect("rollback to patch-dlg-v3");
    assert_eq!(id_rb.target_store_sequence, Some(2));
    assert_eq!(id_rb.target_patch_id.as_deref(), Some("patch-dlg-v3"));
    assert_eq!(id_rb.restored_snapshot_digest_hex, v3.snapshot_digest_hex());
    assert_eq!(bridge.active_asset_snapshot().revision, 3);
    assert_eq!(bridge.status_summary().active_graph_id, "g_side_harbor");
}

#[test]
fn integration_strict_and_safe_recover_corruption_backup_and_degrade() {
    let dir = TempStoreDir::new("strict_safe_recover");
    let store = NarrativeDialogueDeltaPatchStore::open(&dir.path).expect("open store");
    let base = build_baseline_snapshot(1);
    let v2 = build_side_v2_snapshot();
    let v3 = build_side_v3_snapshot();

    // Seed seq 1 and seq 2 into store
    let mut seeder = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("seeder");
    let req1 = NarrativeDialogueDeltaPersistRequest::new(&store, "patch-r1", 1, "dev", "r1");
    seeder
        .hot_swap_to_target_snapshot(&v2, Some(&req1), NarrativeDialogueDeltaHotSwapFault::None)
        .expect("seed v2");
    let req2 = NarrativeDialogueDeltaPersistRequest::new(&store, "patch-r2", 2, "dev", "r2");
    seeder
        .hot_swap_to_target_snapshot(&v3, Some(&req2), NarrativeDialogueDeltaHotSwapFault::None)
        .expect("seed v3");

    // Corrupt active file & leave a dangling .tmp file; .bak still holds seq 1 (v2)
    fs::write(store.active_path(), "<<<CORRUPT ACTIVE RON>>>").expect("corrupt active");
    fs::write(store.root_dir().join("dangling.tmp"), "temp").expect("write tmp");

    // Strict mode must reject with zero side effects
    let mut strict_bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("strict bridge");
    let pre_strict = strict_bridge.runtime_state_digest_blake3();
    let strict_err = strict_bridge
        .load_from_store(&store, NarrativeDialogueDeltaStoreLoadMode::Strict)
        .expect_err("strict load must fail on corrupt active");
    assert!(matches!(
        strict_err,
        NarrativeDialogueDeltaBridgeError::StoreError { .. }
    ));
    assert_eq!(strict_bridge.runtime_state_digest_blake3(), pre_strict);

    // SafeRecover mode must clean .tmp, quarantine corrupt active, and recover from backup/history
    let mut safe_bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("safe bridge");
    let load_out = safe_bridge
        .load_from_store(&store, NarrativeDialogueDeltaStoreLoadMode::SafeRecover)
        .expect("safe recover");
    assert!(!load_out.degraded_to_baseline);
    assert!(load_out.quarantined_count >= 1);
    assert!(load_out.cleaned_temp_files >= 1);
    assert!(matches!(
        load_out.recovery_source,
        Some(
            NarrativeDialogueDeltaPatchRecoverySource::Backup
                | NarrativeDialogueDeltaPatchRecoverySource::History
        )
    ));
    assert_eq!(load_out.loaded_snapshot_seq, Some(1));
    assert_eq!(safe_bridge.active_asset_snapshot().revision, 2);
    assert!(
        safe_bridge
            .events()
            .iter()
            .any(|e| { e.kind == NarrativeDialogueDeltaEventKind::RecoveredFromStore })
    );

    // Now corrupt active, backup, AND all history entries -> clean degrade to baseline
    fs::write(store.active_path(), "BAD_ACTIVE").expect("corrupt active");
    fs::write(store.backup_path(), "BAD_BACKUP").expect("corrupt bak");
    for entry in fs::read_dir(store.history_dir()).expect("read history dir") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            fs::write(&path, "BAD_HISTORY").expect("corrupt history");
        }
    }
    let mut degraded_bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("degraded bridge");
    let degrade_out = degraded_bridge
        .load_from_store(&store, NarrativeDialogueDeltaStoreLoadMode::SafeRecover)
        .expect("degrade to baseline");
    assert!(degrade_out.degraded_to_baseline);
    assert_eq!(degrade_out.loaded_snapshot_seq, None);
    assert_eq!(
        degrade_out.active_snapshot_digest_hex,
        base.snapshot_digest_hex()
    );
    assert!(degraded_bridge.diagnostics().iter().any(|d| {
        d.code == NarrativeDialogueDeltaRuntimeDiagnosticCode::StoreCorruptDegradedToBaseline
    }));
}

#[test]
fn integration_protected_mainline_gate_and_dual_blake3_verification_zero_side_effects() {
    let dir = TempStoreDir::new("gate_blake3");
    let store = NarrativeDialogueDeltaPatchStore::open(&dir.path).expect("open store");
    let base = build_baseline_snapshot(1);

    let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("bridge");

    // 1. Mutate protected mainline graph + remove protected mainline node n_main_oath
    let target_mutated = NarrativeDialogueSetSnapshot::builder("ws-dialogue-int", 2)
        .default_locale("en-US")
        .default_graph_id("g_mainline_act1")
        .active_graph_id("g_side_market")
        .graph(build_mainline_graph("dlg.mainline.intro.v2", false))
        .graph(base.graphs.get("g_side_market").expect("side").clone())
        .protected_mainline_graph("g_mainline_act1")
        .build()
        .expect("target mutated");
    let patch_mutated = plan_narrative_dialogue_delta(&base, &target_mutated).expect("plan");

    let pre_digest = bridge.runtime_state_digest_blake3();
    let err = bridge
        .apply_asset_patch(
            &patch_mutated,
            None,
            NarrativeDialogueDeltaHotSwapFault::None,
        )
        .expect_err("must require approval");
    match err {
        NarrativeDialogueDeltaBridgeError::ApprovalRequired(decision) => {
            assert_eq!(
                decision.verdict,
                NarrativeDialogueDeltaGateVerdict::ApprovalRequired
            );
            assert!(
                decision
                    .protected_graphs_touched
                    .contains("g_mainline_act1")
            );
            assert!(
                decision
                    .protected_nodes_touched
                    .contains("g_mainline_act1::n_main_oath")
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
    // Zero side effects on rejection path
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);
    assert!(bridge.history().is_empty());
    assert!(bridge.diagnostics().is_empty());
    assert!(bridge.events().is_empty());

    // 2. Tampered asset patch payload digest must fail dual-layer BLAKE3 check with zero side effects
    let mut tampered_asset_patch = patch_mutated.clone();
    tampered_asset_patch.payload_digest_blake3[0] ^= 0xFF;
    let err_tampered = bridge
        .apply_asset_patch(
            &tampered_asset_patch,
            None,
            NarrativeDialogueDeltaHotSwapFault::None,
        )
        .expect_err("tampered payload digest must fail");
    assert!(matches!(
        err_tampered,
        NarrativeDialogueDeltaBridgeError::DigestMismatch {
            subject: "asset patch payload_digest_blake3",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

    // 3. Build store snapshot for mutated mainline and tamper content_blake3_hex
    let mut approved_policy = NarrativeDialogueDeltaRuntimePolicy::default();
    approved_policy
        .approved_locked_graph_ids
        .insert(String::from("g_mainline_act1"));
    approved_policy
        .approved_protected_node_ids
        .insert(String::from("g_mainline_act1::n_main_oath"));
    bridge
        .set_policy(approved_policy)
        .expect("set approved policy");

    let target_store_bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        target_mutated.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("target bridge");
    let build_params = NarrativeDialogueDeltaPatchBuildParams {
        patch_id: "patch-mainline-approved",
        sequence: 1,
        author: "lead-narrative",
        reason: "approved act1 revision",
        previous_snapshot_blake3_hex: None,
        approval_notes: BTreeMap::from([(String::from("approver"), String::from("director"))]),
    };
    let store_snap = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &build_params,
        bridge.active_store_baseline(),
        target_store_bridge.active_store_baseline(),
    )
    .expect("build store snapshot");

    let mut tampered_store_snap = store_snap.clone();
    tampered_store_snap.content_blake3_hex = "0".repeat(64);
    let pre_store_digest = bridge.runtime_state_digest_blake3();
    let err_store_tamper = bridge
        .apply_store_snapshot(
            &tampered_store_snap,
            Some(&store),
            NarrativeDialogueDeltaHotSwapFault::None,
        )
        .expect_err("tampered store content digest must fail");
    assert!(matches!(
        err_store_tamper,
        NarrativeDialogueDeltaBridgeError::DigestMismatch {
            subject: "store snapshot content_blake3_hex",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_store_digest);
    assert!(store.load_active().expect("load active").is_none());

    // 4. StrictApprovedOnly policy blocks RequiresApproval store snapshot with zero side effects
    let mut strict_audit_policy = bridge.policy().clone();
    strict_audit_policy.audit_gate_policy =
        NarrativeDialogueDeltaAuditGatePolicy::StrictApprovedOnly;
    bridge
        .set_policy(strict_audit_policy)
        .expect("set strict audit");
    let pre_strict_audit = bridge.runtime_state_digest_blake3();
    let err_strict_audit = bridge
        .apply_store_snapshot(
            &store_snap,
            Some(&store),
            NarrativeDialogueDeltaHotSwapFault::None,
        )
        .expect_err("StrictApprovedOnly must reject RequiresApproval");
    assert!(matches!(
        err_strict_audit,
        NarrativeDialogueDeltaBridgeError::ApprovalRequired(_)
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_strict_audit);

    // 5. Restore AllowRequiresApprovalWithPolicy and apply cleanly
    let mut allow_policy = bridge.policy().clone();
    allow_policy.audit_gate_policy =
        NarrativeDialogueDeltaAuditGatePolicy::AllowRequiresApprovalWithPolicy;
    bridge.set_policy(allow_policy).expect("restore policy");

    let preview_store = bridge
        .preview_store_snapshot(&store_snap)
        .expect("preview store snapshot");
    assert!(preview_store.gate_decision.is_allowed());
    assert_eq!(
        preview_store.projected_snapshot_digest_hex.as_deref(),
        Some(target_mutated.snapshot_digest_hex().as_str())
    );

    let applied = bridge
        .apply_store_snapshot(
            &store_snap,
            Some(&store),
            NarrativeDialogueDeltaHotSwapFault::None,
        )
        .expect("apply approved store snapshot");
    assert_eq!(applied.tx.status, NarrativeDialogueDeltaTxStatus::Committed);
    assert_eq!(
        applied.active_snapshot_digest_hex,
        target_mutated.snapshot_digest_hex()
    );
    assert!(store.load_active().expect("load active").is_some());
}

#[test]
fn integration_fault_injection_stages_and_store_faults_zero_pollution() {
    let dir = TempStoreDir::new("fault_injection");
    let store = NarrativeDialogueDeltaPatchStore::open(&dir.path).expect("open store");
    let base = build_baseline_snapshot(1);
    let v2 = build_side_v2_snapshot();

    let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("bridge");

    let req = NarrativeDialogueDeltaPersistRequest::new(&store, "patch-fault", 1, "dev", "test");
    let faults = [
        NarrativeDialogueDeltaHotSwapFault::BeforeApply,
        NarrativeDialogueDeltaHotSwapFault::AfterApplyBeforePersist,
        NarrativeDialogueDeltaHotSwapFault::BeforeCommit,
        NarrativeDialogueDeltaHotSwapFault::DuringStorePersist(
            NarrativeDialogueDeltaPatchFaultInjection::FailBeforeReplace,
        ),
        NarrativeDialogueDeltaHotSwapFault::DuringStorePersist(
            NarrativeDialogueDeltaPatchFaultInjection::FailDuringReplaceRollback,
        ),
    ];

    for fault in faults {
        let pre_digest = bridge.runtime_state_digest_blake3();
        let err = bridge
            .hot_swap_to_target_snapshot(&v2, Some(&req), fault)
            .expect_err("injected fault must fail");
        assert!(matches!(
            err,
            NarrativeDialogueDeltaBridgeError::FaultInjected { .. }
        ));
        // Memory state & digest 100% untouched
        assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);
        assert_eq!(bridge.active_asset_snapshot().revision, 1);
        assert_eq!(bridge.rollback_depth(), 0);
        assert!(bridge.history().is_empty());
        // Disk store remains untouched (no active snapshot committed)
        assert!(store.load_active().expect("load active").is_none());
    }
}

#[test]
fn integration_pie_isolation_blocks_disk_writes_and_restores_exact_host_state() {
    let dir = TempStoreDir::new("pie_isolation");
    let store = NarrativeDialogueDeltaPatchStore::open(&dir.path).expect("open store");
    let base = build_baseline_snapshot(1);
    let v2 = build_side_v2_snapshot();
    let v3 = build_side_v3_snapshot();

    let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base,
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("bridge");
    assert_eq!(
        bridge.participant_name(),
        NARRATIVE_DIALOGUE_DELTA_BRIDGE_PARTICIPANT_NAME
    );

    // Commit v2 to disk before entering PIE
    let req1 = NarrativeDialogueDeltaPersistRequest::new(&store, "patch-host-v2", 1, "dev", "v2");
    bridge
        .hot_swap_to_target_snapshot(&v2, Some(&req1), NarrativeDialogueDeltaHotSwapFault::None)
        .expect("commit host v2");
    bridge.advance_logical_tick(42);

    let host_state_hash = bridge.state_hash();
    let host_snapshot = bridge.capture_runtime_snapshot();
    let host_store_active = store.load_active().expect("load active").expect("active");

    // Enter PIE session
    let entered = bridge.enter_pie_session().expect("enter pie");
    assert_eq!(entered, host_state_hash);
    assert!(bridge.is_in_pie_session());

    // Attempting disk persistence during PIE must fail with PiePersistenceBlocked
    let req_pie =
        NarrativeDialogueDeltaPersistRequest::new(&store, "patch-pie-v3", 2, "dev", "pie-v3");
    let blocked_persist = bridge.hot_swap_to_target_snapshot(
        &v3,
        Some(&req_pie),
        NarrativeDialogueDeltaHotSwapFault::None,
    );
    assert!(matches!(
        blocked_persist,
        Err(NarrativeDialogueDeltaBridgeError::PiePersistenceBlocked)
    ));
    assert!(matches!(
        bridge.rollback_to_store_sequence(&store, 1),
        Err(NarrativeDialogueDeltaBridgeError::PiePersistenceBlocked)
    ));
    assert!(matches!(
        bridge.rollback_to_store_patch_id(&store, "patch-host-v2"),
        Err(NarrativeDialogueDeltaBridgeError::PiePersistenceBlocked)
    ));

    // In-memory hot swap during PIE succeeds
    let pie_out = bridge
        .hot_swap_to_target_snapshot(&v3, None, NarrativeDialogueDeltaHotSwapFault::None)
        .expect("in-memory PIE hot swap");
    assert_eq!(
        pie_out.tx.status,
        NarrativeDialogueDeltaTxStatus::CommittedInMemoryOnly
    );
    assert!(pie_out.tx.in_pie_session);
    assert_eq!(bridge.active_asset_snapshot().revision, 3);
    assert_ne!(bridge.state_hash(), host_state_hash);

    // Reset PIE state returns to v2 while remaining in PIE
    bridge.reset_pie_state();
    assert!(bridge.is_in_pie_session());
    assert_eq!(bridge.active_asset_snapshot().revision, 2);

    // Exit PIE restores exact bit-for-bit host state & digest
    let restored = bridge.exit_pie_session().expect("exit pie");
    assert!(!bridge.is_in_pie_session());
    assert_eq!(restored, host_state_hash);
    assert_eq!(bridge.state_hash(), host_state_hash);
    assert_eq!(bridge.capture_runtime_snapshot(), host_snapshot);
    assert_eq!(
        store.load_active().expect("load active").expect("active"),
        host_store_active
    );
}

#[test]
fn integration_snapshot_ron_json_roundtrip_buffer_reuse_and_replay_history() {
    let dir = TempStoreDir::new("codec_and_replay");
    let store = NarrativeDialogueDeltaPatchStore::open(&dir.path).expect("open store");
    let base = build_baseline_snapshot(1);
    let v2 = build_side_v2_snapshot();
    let v3 = build_side_v3_snapshot();

    let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("bridge");

    let req1 = NarrativeDialogueDeltaPersistRequest::new(&store, "patch-c1", 1, "dev", "c1");
    bridge
        .hot_swap_to_target_snapshot(&v2, Some(&req1), NarrativeDialogueDeltaHotSwapFault::None)
        .expect("apply c1");

    // Persist incremental delta v2 -> v3 directly into store for chain replay test
    let v2_baseline = bridge.active_store_baseline().clone();
    let v3_bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        v3.clone(),
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("v3 bridge");
    let chain_params = NarrativeDialogueDeltaPatchBuildParams {
        patch_id: "patch-c2",
        sequence: 2,
        author: "dev",
        reason: "c2 chain",
        previous_snapshot_blake3_hex: bridge.active_content_blake3_hex(),
        approval_notes: BTreeMap::new(),
    };
    let snap_c2 = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
        &chain_params,
        &v2_baseline,
        v3_bridge.active_store_baseline(),
    )
    .expect("snap c2");
    store.save_snapshot(&snap_c2).expect("save snap c2");

    // Replay chain from clean baseline
    let mut replay_bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
        base,
        NarrativeDialogueDeltaRuntimePolicy::default(),
    )
    .expect("replay bridge");
    let replay_out = replay_bridge
        .replay_store_history(&store)
        .expect("replay history");
    assert_eq!(replay_out.replayed_patch_count, 2);
    assert_eq!(replay_out.final_revision, 3);
    assert_eq!(
        replay_out.active_snapshot_digest_hex,
        v3.snapshot_digest_hex()
    );

    // Canonical LF RON & deterministic JSON roundtrip with buffer reuse
    let snap = replay_bridge.capture_runtime_snapshot();
    let mut ron_buf = String::from("previous buffer content");
    snap.to_canonical_ron_into(&mut ron_buf);
    assert!(ron_buf.ends_with('\n'));
    assert!(!ron_buf.contains("\r\n"));
    let decoded_ron =
        NarrativeDialogueDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("decode ron");
    assert_eq!(decoded_ron, snap);

    let mut json_buf = String::from("previous json buffer");
    snap.to_deterministic_json_into(&mut json_buf, false);
    assert!(json_buf.ends_with('\n'));
    assert!(!json_buf.contains("\r\n"));
    let decoded_json =
        NarrativeDialogueDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("decode json");
    assert_eq!(decoded_json, snap);

    // Strict rejection checks: unknown field, duplicate key, float literal, tampered digest
    let bad_unknown = ron_buf.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    extra_bad: 42,",
        1,
    );
    assert!(matches!(
        NarrativeDialogueDeltaRuntimeSnapshot::from_ron_str(&bad_unknown),
        Err(NarrativeDialogueDeltaBridgeError::ParseError { format: "RON", .. })
    ));

    let bad_dup = ron_buf.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    schema_version: 1,",
        1,
    );
    assert!(matches!(
        NarrativeDialogueDeltaRuntimeSnapshot::from_ron_str(&bad_dup),
        Err(NarrativeDialogueDeltaBridgeError::ParseError { format: "RON", .. })
    ));

    let bad_float = json_buf.replacen("\"revision\":3", "\"revision\":3.14", 1);
    assert!(matches!(
        NarrativeDialogueDeltaRuntimeSnapshot::from_json_str(&bad_float),
        Err(NarrativeDialogueDeltaBridgeError::ParseError { format: "JSON", .. })
    ));

    let bad_tamper = json_buf.replacen("\"revision\":3", "\"revision\":4", 1);
    assert!(matches!(
        NarrativeDialogueDeltaRuntimeSnapshot::from_json_str(&bad_tamper),
        Err(NarrativeDialogueDeltaBridgeError::TamperedSnapshot { .. })
    ));
}
