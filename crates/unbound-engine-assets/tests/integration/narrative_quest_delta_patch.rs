use unbound_engine_assets::{
    NARRATIVE_QUEST_DELTA_SCHEMA_VERSION, NarrativeQuestConflictKind, NarrativeQuestConflictReport,
    NarrativeQuestDeltaDiagnosticCode, NarrativeQuestDeltaDiagnosticReport,
    NarrativeQuestDeltaError, NarrativeQuestDeltaPatch, NarrativeQuestDeltaPreflightOptions,
    NarrativeQuestDeltaRollbackPlan, NarrativeQuestDeltaVerificationReport,
    NarrativeQuestGraphDelta, NarrativeQuestGraphDeltaOp, NarrativeQuestProtectedDelta,
    NarrativeQuestProtectedDeltaOp, NarrativeQuestSetSnapshot, QuestGraphRecord, QuestObjective,
    QuestProtectionPolicy, QuestStage, QuestStageKind, QuestTransition,
    apply_narrative_quest_delta, apply_narrative_quest_delta_cloned,
    apply_narrative_quest_delta_rollback, apply_narrative_quest_delta_with_options,
    build_narrative_quest_rollback_plan, detect_narrative_quest_patch_conflicts,
    diagnose_narrative_quest_delta, plan_narrative_quest_delta,
    plan_narrative_quest_delta_with_rollback, preflight_narrative_quest_delta,
    preflight_narrative_quest_delta_with_options, verify_narrative_quest_delta,
};

fn build_mainline_quest() -> QuestGraphRecord {
    let entry = QuestStage::new(
        "stage.entry",
        QuestStageKind::Start,
        "quest.main.entry.title",
        "quest.main.entry.journal",
    )
    .with_objective(QuestObjective::new(
        "obj.find_beacon",
        "quest.main.obj.find_beacon",
        1,
    ))
    .with_transition(
        QuestTransition::new("tr.to_vault", "stage.vault", 10).with_set_flag("beacon_lit"),
    )
    .with_protected_milestone(true);

    let vault = QuestStage::new(
        "stage.vault",
        QuestStageKind::Branch,
        "quest.main.vault.title",
        "quest.main.vault.journal",
    )
    .with_objective(QuestObjective::new(
        "obj.unlock_vault",
        "quest.main.obj.unlock_vault",
        3,
    ))
    .with_transition(
        QuestTransition::new("tr.complete", "stage.done", 1)
            .with_required_flag("beacon_lit")
            .with_reward_tag("reward:relic_key"),
    )
    .with_transition(QuestTransition::new("tr.fail", "stage.failed", 2))
    .with_protected_milestone(true);

    let done = QuestStage::new(
        "stage.done",
        QuestStageKind::Completed,
        "quest.main.done.title",
        "quest.main.done.journal",
    )
    .with_reward_tag("reward:main_xp");

    let failed = QuestStage::new(
        "stage.failed",
        QuestStageKind::Failed,
        "quest.main.failed.title",
        "quest.main.failed.journal",
    );

    QuestGraphRecord::new(
        "quest.main_beacon",
        "quest.main.title",
        "quest.main.summary",
        "stage.entry",
    )
    .with_protection(QuestProtectionPolicy::MainlineCore)
    .with_protected_stage("stage.entry")
    .with_tag("act1")
    .with_metadata("chapter", "1")
    .with_stage(entry)
    .with_stage(vault)
    .with_stage(done)
    .with_stage(failed)
}

fn build_side_quest(quest_id: &str, objective_count: u32) -> QuestGraphRecord {
    let start = QuestStage::new(
        "stage.start",
        QuestStageKind::Start,
        "quest.side.start.title",
        "quest.side.start.journal",
    )
    .with_objective(QuestObjective::new(
        "obj.gather",
        "quest.side.obj.gather",
        objective_count,
    ))
    .with_transition(QuestTransition::new("tr.finish", "stage.complete", 1))
    .with_transition(QuestTransition::new("tr.abandon", "stage.abandoned", 2));

    let complete = QuestStage::new(
        "stage.complete",
        QuestStageKind::Completed,
        "quest.side.complete.title",
        "quest.side.complete.journal",
    )
    .with_reward_tag("reward:coins_100");

    let abandoned = QuestStage::new(
        "stage.abandoned",
        QuestStageKind::Abandoned,
        "quest.side.abandoned.title",
        "quest.side.abandoned.journal",
    );

    QuestGraphRecord::new(
        quest_id,
        "quest.side.title",
        "quest.side.summary",
        "stage.start",
    )
    .with_prerequisite_quest("quest.main_beacon")
    .with_stage(start)
    .with_stage(complete)
    .with_stage(abandoned)
}

fn build_v1_snapshot() -> NarrativeQuestSetSnapshot {
    NarrativeQuestSetSnapshot::builder("survivor.narrative.quests", 1)
        .default_locale("en-US")
        .quest(build_mainline_quest())
        .quest(build_side_quest("quest.side_forage", 4))
        .protected_mainline_quest("quest.main_beacon")
        .build()
        .expect("v1 snapshot")
}

fn build_v2_snapshot() -> NarrativeQuestSetSnapshot {
    NarrativeQuestSetSnapshot::builder("survivor.narrative.quests", 2)
        .default_locale("zh-CN")
        .quest(build_mainline_quest())
        .quest(build_side_quest("quest.side_forage", 8))
        .quest(build_side_quest("quest.side_escort", 1))
        .protected_mainline_quest("quest.main_beacon")
        .build()
        .expect("v2 snapshot")
}

fn reseal_patch(patch: &mut NarrativeQuestDeltaPatch) {
    let mut scratch = Vec::with_capacity(512);
    patch.stats = patch.recompute_stats();
    patch.payload_digest_blake3 = patch.compute_payload_digest_blake3_into(&mut scratch);
    patch.patch_digest_blake3 = patch.compute_patch_digest_blake3_into(&mut scratch);
}

#[test]
fn narrative_quest_delta_e2e_plan_apply_idempotent_replay_and_rollback() {
    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();

    let (patch_a, rb_a) = plan_narrative_quest_delta_with_rollback(&v1, &v2).expect("plan a");
    let (patch_b, rb_b) = plan_narrative_quest_delta_with_rollback(&v1, &v2).expect("plan b");
    assert_eq!(patch_a, patch_b);
    assert_eq!(rb_a, rb_b);
    assert_eq!(
        rb_a,
        build_narrative_quest_rollback_plan(&v1, &v2).expect("standalone rollback")
    );
    assert_eq!(patch_a.schema_version, NARRATIVE_QUEST_DELTA_SCHEMA_VERSION);
    assert!(patch_a.verify_self_digest());
    assert!(rb_a.verify_self_digest());

    let diag = preflight_narrative_quest_delta(&v1, &patch_a);
    assert!(diag.passed, "diagnostics: {:?}", diag.diagnostics);
    assert_eq!(diag, diagnose_narrative_quest_delta(&v1, &patch_a));
    let receipt = verify_narrative_quest_delta(&v1, &patch_a).expect("verify");
    assert!(receipt.verify_self_digest());

    let cloned_out = apply_narrative_quest_delta_cloned(&v1, &patch_a).expect("cloned apply");
    assert_eq!(cloned_out.applied_snapshot, v2);
    assert_eq!(cloned_out.rollback_plan, rb_a);
    assert_eq!(cloned_out.verification_report, receipt);

    let mut live = v1.clone();
    let applied = apply_narrative_quest_delta(&mut live, &patch_a).expect("in-place apply");
    assert_eq!(live, v2);
    assert!(!applied.idempotent_noop);

    let replay_denied = preflight_narrative_quest_delta(&live, &patch_a);
    assert!(!replay_denied.passed);
    assert!(replay_denied.has_code(NarrativeQuestDeltaDiagnosticCode::RevisionDrift));
    assert!(replay_denied.has_code(NarrativeQuestDeltaDiagnosticCode::BaseDigestDrift));

    let idempotent_opts = NarrativeQuestDeltaPreflightOptions {
        allow_idempotent_replay: true,
        ..NarrativeQuestDeltaPreflightOptions::default()
    };
    let replay_diag =
        preflight_narrative_quest_delta_with_options(&live, &patch_a, &idempotent_opts);
    assert!(replay_diag.passed);
    assert!(replay_diag.idempotent_noop);
    assert!(replay_diag.has_code(NarrativeQuestDeltaDiagnosticCode::AlreadyAppliedIdempotent));

    let replay_out =
        apply_narrative_quest_delta_with_options(&mut live, &patch_a, &idempotent_opts)
            .expect("idempotent replay succeeds");
    assert!(replay_out.idempotent_noop);
    assert_eq!(live, v2);

    let rb_receipt =
        apply_narrative_quest_delta_rollback(&mut live, &applied.rollback_plan).expect("rollback");
    assert!(rb_receipt.verify_self_digest());
    assert_eq!(live, v1);
    assert_eq!(live.snapshot_digest_blake3, v1.snapshot_digest_blake3);
}

#[test]
fn narrative_quest_delta_enforces_protected_mainline_and_stage_guards_with_zero_side_effects() {
    let v1 = build_v1_snapshot();

    let mut downgraded_main = build_mainline_quest();
    downgraded_main.protection = QuestProtectionPolicy::Standard;
    downgraded_main.protected_stage_ids.clear();
    downgraded_main
        .stages
        .get_mut("stage.vault")
        .expect("vault")
        .protected_milestone = false;

    let target = NarrativeQuestSetSnapshot::builder("survivor.narrative.quests", 2)
        .default_locale("en-US")
        .quest(downgraded_main)
        .quest(build_side_quest("quest.side_forage", 4))
        .build()
        .expect("target with downgraded mainline");
    let patch = plan_narrative_quest_delta(&v1, &target).expect("plan");

    let diag = preflight_narrative_quest_delta(&v1, &patch);
    assert!(!diag.passed);
    assert!(diag.has_code(NarrativeQuestDeltaDiagnosticCode::LockedQuestMutationDenied));
    assert!(diag.has_code(NarrativeQuestDeltaDiagnosticCode::ProtectedStageMutationDenied));
    assert!(
        diag.has_code(NarrativeQuestDeltaDiagnosticCode::ProtectedMainlinePolicyMutationDenied)
    );

    let mut live = v1.clone();
    let err = apply_narrative_quest_delta(&mut live, &patch).expect_err("must reject");
    assert!(matches!(
        err,
        NarrativeQuestDeltaError::PreflightFailed { .. }
    ));
    assert_eq!(live, v1);

    let approved_opts = NarrativeQuestDeltaPreflightOptions {
        allow_locked_quest_mutation: true,
        allow_protected_stage_mutation: true,
        allow_protected_mainline_policy_change: true,
        ..NarrativeQuestDeltaPreflightOptions::default()
    };
    let outcome = apply_narrative_quest_delta_with_options(&mut live, &patch, &approved_opts)
        .expect("approved apply succeeds");
    assert_eq!(live, target);

    apply_narrative_quest_delta_rollback(&mut live, &outcome.rollback_plan)
        .expect("rollback restores mainline protection");
    assert_eq!(live, v1);
}

#[test]
fn narrative_quest_delta_rejects_graph_topology_violations_in_preflight() {
    let v1 = build_v1_snapshot();
    let noop = plan_narrative_quest_delta(&v1, &v1).expect("noop");

    let mut cyclic_quest = build_side_quest("quest.side_cycle", 1);
    let stage_a = QuestStage::new(
        "stage.loop_a",
        QuestStageKind::Start,
        "quest.loop.a.title",
        "quest.loop.a.journal",
    )
    .with_transition(QuestTransition::new("tr.to_b", "stage.loop_b", 1));
    let stage_b = QuestStage::new(
        "stage.loop_b",
        QuestStageKind::Active,
        "quest.loop.b.title",
        "quest.loop.b.journal",
    )
    .with_transition(QuestTransition::new("tr.to_a", "stage.loop_a", 1));
    cyclic_quest.entry_stage_id = "stage.loop_a".to_owned();
    cyclic_quest.stages.clear();
    cyclic_quest
        .stages
        .insert("stage.loop_a".to_owned(), stage_a);
    cyclic_quest
        .stages
        .insert("stage.loop_b".to_owned(), stage_b);

    let mut crafted = noop;
    crafted.target_revision = 2;
    crafted.quest_deltas = vec![NarrativeQuestGraphDelta {
        quest_id: "quest.side_cycle".to_owned(),
        op: NarrativeQuestGraphDeltaOp::Add {
            after: Box::new(cyclic_quest),
        },
    }];
    crafted.protected_mainline_quest_deltas = vec![NarrativeQuestProtectedDelta {
        quest_id: "quest.missing_main".to_owned(),
        op: NarrativeQuestProtectedDeltaOp::Add,
    }];
    reseal_patch(&mut crafted);

    let diag = preflight_narrative_quest_delta(&v1, &crafted);
    assert!(!diag.passed);
    assert!(diag.has_code(NarrativeQuestDeltaDiagnosticCode::NoExitStronglyConnectedCycle));
    assert!(diag.has_code(NarrativeQuestDeltaDiagnosticCode::DanglingProtectedQuest));
}

#[test]
fn narrative_quest_delta_detects_concurrent_patch_conflicts_and_disjoint_merges() {
    let v1 = build_v1_snapshot();

    let left_target = NarrativeQuestSetSnapshot::builder("survivor.narrative.quests", 2)
        .default_locale("en-US")
        .quest(build_mainline_quest())
        .quest(build_side_quest("quest.side_forage", 4))
        .quest(build_side_quest("quest.side_left", 2))
        .protected_mainline_quest("quest.main_beacon")
        .build()
        .expect("left target");
    let left_patch = plan_narrative_quest_delta(&v1, &left_target).expect("left patch");

    let right_target = NarrativeQuestSetSnapshot::builder("survivor.narrative.quests", 2)
        .default_locale("en-US")
        .quest(build_mainline_quest())
        .quest(build_side_quest("quest.side_forage", 4))
        .quest(build_side_quest("quest.side_right", 3))
        .protected_mainline_quest("quest.main_beacon")
        .build()
        .expect("right target");
    let right_patch = plan_narrative_quest_delta(&v1, &right_target).expect("right patch");

    let disjoint = detect_narrative_quest_patch_conflicts(&left_patch, &right_patch);
    assert!(disjoint.is_conflict_free);
    assert!(disjoint.verify_self_digest());

    let conflict_target = NarrativeQuestSetSnapshot::builder("survivor.narrative.quests", 2)
        .default_locale("ja-JP")
        .quest(build_mainline_quest())
        .quest(build_side_quest("quest.side_forage", 9))
        .protected_mainline_quest("quest.main_beacon")
        .build()
        .expect("conflict target");
    let conflict_a = plan_narrative_quest_delta(&v1, &build_v2_snapshot()).expect("v2 patch");
    let conflict_b = plan_narrative_quest_delta(&v1, &conflict_target).expect("conflict b");

    let conflict_report = detect_narrative_quest_patch_conflicts(&conflict_a, &conflict_b);
    assert!(!conflict_report.is_conflict_free);
    assert!(conflict_report.has_conflict_kind(NarrativeQuestConflictKind::DefaultLocaleConflict));
    assert!(conflict_report.has_conflict_kind(NarrativeQuestConflictKind::QuestGraphConflict));

    let report_json = conflict_report.to_deterministic_json();
    assert_eq!(
        NarrativeQuestConflictReport::from_json_str(&report_json).expect("conflict report json"),
        conflict_report
    );
}

#[test]
fn narrative_quest_delta_ron_json_roundtrip_and_strict_tamper_rejection() {
    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();
    let (patch, rb) = plan_narrative_quest_delta_with_rollback(&v1, &v2).expect("plan");
    let diag = preflight_narrative_quest_delta(&v1, &patch);
    let receipt = verify_narrative_quest_delta(&v1, &patch).expect("verify");

    let mut buf = String::new();
    patch.to_canonical_ron_into(&mut buf).expect("patch ron");
    assert!(!buf.contains('\r'));
    assert_eq!(
        NarrativeQuestDeltaPatch::from_ron_str(&buf).expect("parse patch ron"),
        patch
    );

    patch.to_deterministic_json_into(&mut buf);
    assert!(!buf.contains('\r'));
    assert_eq!(
        NarrativeQuestDeltaPatch::from_json_str(&buf).expect("parse patch json"),
        patch
    );

    let with_unknown = buf.replacen(
        "\"workspace_id\":",
        "\"rogue_field\":1,\"workspace_id\":",
        1,
    );
    assert!(NarrativeQuestDeltaPatch::from_json_str(&with_unknown).is_err());

    let with_dup = buf.replacen(
        "\"base_revision\":1,",
        "\"base_revision\":1,\"base_revision\":1,",
        1,
    );
    assert!(NarrativeQuestDeltaPatch::from_json_str(&with_dup).is_err());

    let rb_json = rb.to_deterministic_json();
    assert_eq!(
        NarrativeQuestDeltaRollbackPlan::from_json_str(&rb_json).expect("rb parse"),
        rb
    );
    let tampered_rb = rb_json.replacen("\"to_revision\":1", "\"to_revision\":9", 1);
    assert!(matches!(
        NarrativeQuestDeltaRollbackPlan::from_json_str(&tampered_rb),
        Err(NarrativeQuestDeltaError::DigestMismatch { .. })
    ));

    let diag_json = diag.to_deterministic_json();
    assert_eq!(
        NarrativeQuestDeltaDiagnosticReport::from_json_str(&diag_json).expect("diag parse"),
        diag
    );

    let receipt_ron = receipt.to_canonical_ron().expect("receipt ron");
    assert_eq!(
        NarrativeQuestDeltaVerificationReport::from_ron_str(&receipt_ron).expect("receipt parse"),
        receipt
    );
}
