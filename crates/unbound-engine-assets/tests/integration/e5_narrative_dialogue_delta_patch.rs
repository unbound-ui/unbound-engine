use unbound_engine_assets::{
    NarrativeDialogueChoice, NarrativeDialogueDeltaDiagnosticCode, NarrativeDialogueDeltaError,
    NarrativeDialogueDeltaPatch, NarrativeDialogueDeltaPreflightOptions,
    NarrativeDialogueDeltaRollbackPlan, NarrativeDialogueDeltaVerificationReport,
    NarrativeDialogueGraphDelta, NarrativeDialogueGraphDeltaOp, NarrativeDialogueGraphRecord,
    NarrativeDialogueNode, NarrativeDialogueNodeKind, NarrativeDialogueProtectionPolicy,
    NarrativeDialogueSetSnapshot, NarrativeDialogueSetSnapshotBuilder,
    apply_narrative_dialogue_delta, apply_narrative_dialogue_delta_cloned,
    apply_narrative_dialogue_delta_cloned_with_options, apply_narrative_dialogue_delta_rollback,
    apply_narrative_dialogue_delta_rollback_cloned, apply_narrative_dialogue_delta_with_options,
    build_narrative_dialogue_rollback_plan, diagnose_narrative_dialogue_delta,
    diagnose_narrative_dialogue_delta_with_options, plan_narrative_dialogue_delta,
    plan_narrative_dialogue_delta_with_rollback, preflight_narrative_dialogue_delta,
    preflight_narrative_dialogue_delta_with_options, verify_narrative_dialogue_delta,
    verify_narrative_dialogue_delta_with_options,
};

fn build_mainline_prologue_graph() -> NarrativeDialogueGraphRecord {
    NarrativeDialogueGraphRecord::new("mainline.prologue", "Prologue Opening", "entry")
        .with_description("Protected core storyline opening dialogue")
        .with_protection(NarrativeDialogueProtectionPolicy::MainlineCore)
        .with_protected_node("entry")
        .with_tag("mainline")
        .with_metadata("chapter", "01")
        .with_node(
            NarrativeDialogueNode::new("entry", NarrativeDialogueNodeKind::Line, "dlg.pro.hello")
                .with_speaker("npc.elder")
                .with_next_node("choose_path")
                .with_protected_mainline(true)
                .with_set_flag("story.prologue_started"),
        )
        .with_node(
            NarrativeDialogueNode::new(
                "choose_path",
                NarrativeDialogueNodeKind::Choice,
                "dlg.pro.choose",
            )
            .with_speaker("npc.elder")
            .with_choice(
                NarrativeDialogueChoice::new("accept", "dlg.pro.accept", "closing", 10)
                    .with_set_flag("story.quest_accepted"),
            )
            .with_choice(NarrativeDialogueChoice::new(
                "defer",
                "dlg.pro.defer",
                "closing",
                20,
            )),
        )
        .with_node(
            NarrativeDialogueNode::new("closing", NarrativeDialogueNodeKind::End, "dlg.pro.bye")
                .with_speaker("npc.elder"),
        )
}

fn build_side_tavern_graph_v1() -> NarrativeDialogueGraphRecord {
    NarrativeDialogueGraphRecord::new("side.tavern", "Harbor Tavern", "greet")
        .with_description("Optional harbor tavern gossip graph")
        .with_protection(NarrativeDialogueProtectionPolicy::Standard)
        .with_tag("side")
        .with_metadata("zone", "harbor")
        .with_node(
            NarrativeDialogueNode::new("greet", NarrativeDialogueNodeKind::Choice, "dlg.tav.greet")
                .with_speaker("npc.barkeep")
                .with_choice(
                    NarrativeDialogueChoice::new("drink", "dlg.tav.drink", "serve", 10)
                        .with_required_flag("story.prologue_started"),
                )
                .with_choice(NarrativeDialogueChoice::new(
                    "leave",
                    "dlg.tav.leave",
                    "exit",
                    20,
                )),
        )
        .with_node(
            NarrativeDialogueNode::new("serve", NarrativeDialogueNodeKind::Jump, "dlg.tav.serve")
                .with_speaker("npc.barkeep")
                .with_next_node("greet"),
        )
        .with_node(
            NarrativeDialogueNode::new("exit", NarrativeDialogueNodeKind::End, "dlg.tav.bye")
                .with_speaker("npc.barkeep"),
        )
}

fn build_side_tavern_graph_v2() -> NarrativeDialogueGraphRecord {
    NarrativeDialogueGraphRecord::new("side.tavern", "Harbor Tavern Expanded", "greet")
        .with_description("Expanded harbor tavern gossip graph with rumor branch")
        .with_protection(NarrativeDialogueProtectionPolicy::Standard)
        .with_tag("side")
        .with_tag("rumor")
        .with_metadata("zone", "harbor")
        .with_node(
            NarrativeDialogueNode::new(
                "greet",
                NarrativeDialogueNodeKind::Choice,
                "dlg.tav.greet_v2",
            )
            .with_speaker("npc.barkeep")
            .with_choice(
                NarrativeDialogueChoice::new("drink", "dlg.tav.drink", "serve", 10)
                    .with_required_flag("story.prologue_started"),
            )
            .with_choice(
                NarrativeDialogueChoice::new("rumor", "dlg.tav.rumor", "rumor_line", 15)
                    .with_set_flag("quest.harbor_rumor"),
            )
            .with_choice(NarrativeDialogueChoice::new(
                "leave",
                "dlg.tav.leave",
                "exit",
                20,
            )),
        )
        .with_node(
            NarrativeDialogueNode::new("serve", NarrativeDialogueNodeKind::Jump, "dlg.tav.serve")
                .with_speaker("npc.barkeep")
                .with_next_node("greet"),
        )
        .with_node(
            NarrativeDialogueNode::new(
                "rumor_line",
                NarrativeDialogueNodeKind::Line,
                "dlg.tav.rumor_text",
            )
            .with_speaker("npc.barkeep")
            .with_next_node("exit"),
        )
        .with_node(
            NarrativeDialogueNode::new("exit", NarrativeDialogueNodeKind::End, "dlg.tav.bye")
                .with_speaker("npc.barkeep"),
        )
}

fn build_side_guild_graph() -> NarrativeDialogueGraphRecord {
    NarrativeDialogueGraphRecord::new("side.guild", "Adventurer Guild", "counter")
        .with_description("Guild board dialogue")
        .with_protection(NarrativeDialogueProtectionPolicy::Standard)
        .with_tag("guild")
        .with_node(
            NarrativeDialogueNode::new(
                "counter",
                NarrativeDialogueNodeKind::End,
                "dlg.guild.hello",
            )
            .with_speaker("npc.clerk"),
        )
}

fn build_locked_epilogue_graph() -> NarrativeDialogueGraphRecord {
    NarrativeDialogueGraphRecord::new("mainline.epilogue", "Locked Epilogue", "finale")
        .with_description("Immutable locked epilogue dialogue")
        .with_protection(NarrativeDialogueProtectionPolicy::Locked)
        .with_protected_node("finale")
        .with_tag("epilogue")
        .with_node(
            NarrativeDialogueNode::new("finale", NarrativeDialogueNodeKind::End, "dlg.epi.end")
                .with_speaker("npc.narrator")
                .with_protected_mainline(true),
        )
}

#[test]
fn e2e_plan_verify_apply_and_rollback_preserves_byte_identical_digests() {
    let base = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.campaign", 10)
        .default_locale("en-US")
        .graph(build_mainline_prologue_graph())
        .graph(build_side_tavern_graph_v1())
        .protected_mainline_graph("mainline.prologue")
        .build()
        .expect("build base snapshot");

    let target = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.campaign", 11)
        .default_locale("zh-CN")
        .graph(build_mainline_prologue_graph())
        .graph(build_side_tavern_graph_v2())
        .graph(build_side_guild_graph())
        .protected_mainline_graph("mainline.prologue")
        .build()
        .expect("build target snapshot");

    let (patch, rollback) =
        plan_narrative_dialogue_delta_with_rollback(&base, &target).expect("plan with rollback");
    let standalone_patch = plan_narrative_dialogue_delta(&base, &target).expect("plan standalone");
    let standalone_rollback =
        build_narrative_dialogue_rollback_plan(&base, &target).expect("build rollback");
    assert_eq!(patch, standalone_patch);
    assert_eq!(rollback, standalone_rollback);
    assert_eq!(patch.stats.added_graphs, 1);
    assert_eq!(patch.stats.updated_graphs, 1);
    assert_eq!(patch.stats.removed_graphs, 0);

    let preflight = preflight_narrative_dialogue_delta(&base, &patch);
    assert!(preflight.passed);
    assert_eq!(preflight.summary.error_count, 0);

    let diag = diagnose_narrative_dialogue_delta(&base, &patch);
    assert_eq!(diag, preflight);

    let receipt = verify_narrative_dialogue_delta(&base, &patch).expect("verify");
    assert_eq!(receipt.base_digest_blake3, base.snapshot_digest_blake3);
    assert_eq!(receipt.target_digest_blake3, target.snapshot_digest_blake3);
    assert_eq!(receipt.payload_digest_blake3, patch.payload_digest_blake3);
    assert_eq!(receipt.patch_digest_blake3, patch.patch_digest_blake3);

    let cloned_outcome =
        apply_narrative_dialogue_delta_cloned(&base, &patch).expect("apply cloned");
    assert_eq!(cloned_outcome.applied_snapshot, target);
    assert_eq!(
        cloned_outcome.applied_snapshot.snapshot_digest_blake3,
        target.snapshot_digest_blake3
    );
    assert_eq!(cloned_outcome.verification_report, receipt);

    let mut live = base.clone();
    let in_place_outcome = apply_narrative_dialogue_delta(&mut live, &patch).expect("apply live");
    assert_eq!(live, target);
    assert_eq!(in_place_outcome.verification_report, receipt);

    let (restored_clone, rb_clone_receipt) =
        apply_narrative_dialogue_delta_rollback_cloned(&live, &rollback).expect("rollback cloned");
    assert_eq!(restored_clone, base);
    assert_eq!(
        restored_clone.snapshot_digest_blake3,
        base.snapshot_digest_blake3
    );
    assert_eq!(
        rb_clone_receipt.target_digest_blake3,
        base.snapshot_digest_blake3
    );

    let rb_live_receipt =
        apply_narrative_dialogue_delta_rollback(&mut live, &rollback).expect("rollback live");
    assert_eq!(live, base);
    assert_eq!(live.snapshot_digest_blake3, base.snapshot_digest_blake3);
    assert_eq!(rb_live_receipt, rb_clone_receipt);
}

#[test]
fn e2e_protected_mainline_and_locked_graph_guards_are_zero_side_effect_and_overrideable() {
    let base = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.guard", 1)
        .default_locale("en-US")
        .graph(build_mainline_prologue_graph())
        .graph(build_locked_epilogue_graph())
        .protected_mainline_graph("mainline.prologue")
        .protected_mainline_graph("mainline.epilogue")
        .build()
        .expect("build base");

    let mut trimmed_mainline = build_mainline_prologue_graph();
    trimmed_mainline.protected_node_ids.clear();
    if let Some(entry) = trimmed_mainline.nodes.get_mut("entry") {
        entry.protected_mainline = false;
    }

    let mut modified_locked = build_locked_epilogue_graph();
    modified_locked.display_name = String::from("Unlocked Epilogue");

    let target = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.guard", 2)
        .default_locale("en-US")
        .graph(trimmed_mainline)
        .graph(modified_locked)
        .protected_mainline_graph("mainline.prologue")
        .protected_mainline_graph("mainline.epilogue")
        .build()
        .expect("build target");

    let (patch, rollback) =
        plan_narrative_dialogue_delta_with_rollback(&base, &target).expect("plan");

    let blocked_diag = diagnose_narrative_dialogue_delta(&base, &patch);
    assert!(!blocked_diag.passed);
    assert!(blocked_diag.diagnostics.iter().any(|d| {
        d.code == NarrativeDialogueDeltaDiagnosticCode::ProtectedMainlineNodeRemovalDenied
    }));
    assert!(
        blocked_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeDialogueDeltaDiagnosticCode::LockedGraphMutationDenied)
    );

    let mut live = base.clone();
    let err = apply_narrative_dialogue_delta(&mut live, &patch)
        .expect_err("default options must block protected mainline and locked graph mutations");
    assert!(matches!(
        err,
        NarrativeDialogueDeltaError::PreflightFailed { .. }
    ));
    assert_eq!(live, base);

    let mut approved = NarrativeDialogueDeltaPreflightOptions::default();
    approved
        .approved_protected_node_ids
        .insert(String::from("mainline.prologue::entry"));
    approved
        .approved_locked_graph_ids
        .insert(String::from("mainline.prologue"));
    approved
        .approved_locked_graph_ids
        .insert(String::from("mainline.epilogue"));

    let preflight_ok = preflight_narrative_dialogue_delta_with_options(&base, &patch, &approved);
    assert!(preflight_ok.passed);
    let diag_ok = diagnose_narrative_dialogue_delta_with_options(&base, &patch, &approved);
    assert!(diag_ok.passed);

    let verify_ok = verify_narrative_dialogue_delta_with_options(&base, &patch, &approved)
        .expect("verify approved");
    let cloned_ok = apply_narrative_dialogue_delta_cloned_with_options(&base, &patch, &approved)
        .expect("apply cloned approved");
    assert_eq!(cloned_ok.applied_snapshot, target);
    assert_eq!(cloned_ok.verification_report, verify_ok);

    let applied_outcome = apply_narrative_dialogue_delta_with_options(&mut live, &patch, &approved)
        .expect("apply live approved");
    assert_eq!(live, target);
    assert_eq!(applied_outcome.verification_report, verify_ok);

    apply_narrative_dialogue_delta_rollback(&mut live, &rollback)
        .expect("rollback must restore protected state cleanly");
    assert_eq!(live, base);
}

#[test]
fn e2e_graph_topology_integrity_and_tampered_patch_interception() {
    let dangling_graph = NarrativeDialogueGraphRecord::new("side.dangling", "Dangling", "start")
        .with_node(
            NarrativeDialogueNode::new("start", NarrativeDialogueNodeKind::Line, "dlg.d.start")
                .with_next_node("ghost_node"),
        );
    assert!(matches!(
        dangling_graph.validate(),
        Err(NarrativeDialogueDeltaError::DanglingTargetNode { .. })
    ));

    let missing_entry_graph =
        NarrativeDialogueGraphRecord::new("side.missing_entry", "Missing Entry", "missing")
            .with_node(NarrativeDialogueNode::new(
                "other",
                NarrativeDialogueNodeKind::End,
                "dlg.m.other",
            ));
    assert!(matches!(
        missing_entry_graph.validate(),
        Err(NarrativeDialogueDeltaError::MissingEntryNode { .. })
    ));

    let orphan_graph = NarrativeDialogueGraphRecord::new("side.orphan", "Orphan", "start")
        .with_node(NarrativeDialogueNode::new(
            "start",
            NarrativeDialogueNodeKind::End,
            "dlg.o.start",
        ))
        .with_node(NarrativeDialogueNode::new(
            "island",
            NarrativeDialogueNodeKind::End,
            "dlg.o.island",
        ));
    assert!(matches!(
        orphan_graph.validate(),
        Err(NarrativeDialogueDeltaError::OrphanUnreachableNode { .. })
    ));

    let dead_end_graph =
        NarrativeDialogueGraphRecord::new("side.dead", "Dead End", "start").with_node(
            NarrativeDialogueNode::new("start", NarrativeDialogueNodeKind::Line, "dlg.dead.start"),
        );
    assert!(matches!(
        dead_end_graph.validate(),
        Err(NarrativeDialogueDeltaError::NonTerminalDeadEnd { .. })
    ));

    let infinite_cycle_graph =
        NarrativeDialogueGraphRecord::new("side.cycle", "Infinite Loop", "a")
            .with_node(
                NarrativeDialogueNode::new("a", NarrativeDialogueNodeKind::Choice, "dlg.c.a")
                    .with_choice(NarrativeDialogueChoice::new("to_b", "dlg.c.to_b", "b", 10)),
            )
            .with_node(
                NarrativeDialogueNode::new("b", NarrativeDialogueNodeKind::Choice, "dlg.c.b")
                    .with_choice(NarrativeDialogueChoice::new("to_a", "dlg.c.to_a", "a", 10)),
            );
    assert!(matches!(
        infinite_cycle_graph.validate(),
        Err(NarrativeDialogueDeltaError::IllegalChoiceCycle { .. })
    ));

    let base = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.tamper", 1)
        .default_locale("en-US")
        .graph(build_mainline_prologue_graph())
        .graph(build_side_tavern_graph_v1())
        .build()
        .expect("build base");
    let target = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.tamper", 2)
        .default_locale("en-US")
        .graph(build_mainline_prologue_graph())
        .graph(build_side_tavern_graph_v2())
        .build()
        .expect("build target");

    let patch = plan_narrative_dialogue_delta(&base, &target).expect("plan");

    let mut drifted_base = base.clone();
    drifted_base.revision = 99;
    let drift_diag = diagnose_narrative_dialogue_delta(&drifted_base, &patch);
    assert!(!drift_diag.passed);
    assert!(
        drift_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeDialogueDeltaDiagnosticCode::RevisionDrift)
    );

    let mut tampered_patch = patch.clone();
    tampered_patch.payload_digest_blake3[0] ^= 0xff;
    let tamper_diag = diagnose_narrative_dialogue_delta(&base, &tampered_patch);
    assert!(!tamper_diag.passed);
    assert!(
        tamper_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeDialogueDeltaDiagnosticCode::PayloadDigestMismatch)
    );

    let mut duplicate_and_noop_patch = patch.clone();
    duplicate_and_noop_patch
        .graph_deltas
        .push(NarrativeDialogueGraphDelta {
            graph_id: String::from("side.nonexistent"),
            op: NarrativeDialogueGraphDeltaOp::Remove {
                before: build_side_guild_graph(),
            },
        });
    duplicate_and_noop_patch
        .graph_deltas
        .push(NarrativeDialogueGraphDelta {
            graph_id: String::from("side.tavern"),
            op: NarrativeDialogueGraphDeltaOp::Remove {
                before: build_side_tavern_graph_v1(),
            },
        });
    let conflict_diag = diagnose_narrative_dialogue_delta(&base, &duplicate_and_noop_patch);
    assert!(!conflict_diag.passed);
    assert!(
        conflict_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeDialogueDeltaDiagnosticCode::MissingTargetForRemoval)
    );
    assert!(
        conflict_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeDialogueDeltaDiagnosticCode::UnsortedOrDuplicateDelta)
    );

    let mut untouched = base.clone();
    assert!(apply_narrative_dialogue_delta(&mut untouched, &tampered_patch).is_err());
    assert_eq!(untouched, base);
}

#[test]
fn e2e_canonical_lf_ron_and_deterministic_json_roundtrip_and_strict_unknown_fields() {
    let base = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.serde", 3)
        .default_locale("en-US")
        .graph(build_mainline_prologue_graph())
        .graph(build_side_tavern_graph_v1())
        .protected_mainline_graph("mainline.prologue")
        .build()
        .expect("build base");
    let target = NarrativeDialogueSetSnapshotBuilder::new("game.narrative.serde", 4)
        .default_locale("en-US")
        .graph(build_mainline_prologue_graph())
        .graph(build_side_tavern_graph_v2())
        .protected_mainline_graph("mainline.prologue")
        .build()
        .expect("build target");

    let (patch, rollback) =
        plan_narrative_dialogue_delta_with_rollback(&base, &target).expect("plan");
    let receipt = verify_narrative_dialogue_delta(&base, &patch).expect("verify");

    let mut ron_buf = String::with_capacity(4096);
    let mut json_buf = String::with_capacity(4096);

    base.to_canonical_ron_into(&mut ron_buf).expect("base ron");
    assert!(!ron_buf.contains('\r'));
    assert_eq!(
        NarrativeDialogueSetSnapshot::from_ron_str(&ron_buf).expect("parse base ron"),
        base
    );

    base.to_deterministic_json_into(&mut json_buf);
    assert!(!json_buf.contains('\r'));
    assert_eq!(
        NarrativeDialogueSetSnapshot::from_json_str(&json_buf).expect("parse base json"),
        base
    );

    patch
        .to_canonical_ron_into(&mut ron_buf)
        .expect("patch ron");
    assert!(!ron_buf.contains('\r'));
    assert_eq!(
        NarrativeDialogueDeltaPatch::from_ron_str(&ron_buf).expect("parse patch ron"),
        patch
    );

    patch.to_deterministic_json_into(&mut json_buf);
    assert!(!json_buf.contains('\r'));
    assert_eq!(
        NarrativeDialogueDeltaPatch::from_json_str(&json_buf).expect("parse patch json"),
        patch
    );

    rollback
        .to_canonical_ron_into(&mut ron_buf)
        .expect("rollback ron");
    assert_eq!(
        NarrativeDialogueDeltaRollbackPlan::from_ron_str(&ron_buf).expect("parse rollback ron"),
        rollback
    );

    receipt
        .to_canonical_ron_into(&mut ron_buf)
        .expect("receipt ron");
    assert_eq!(
        NarrativeDialogueDeltaVerificationReport::from_ron_str(&ron_buf)
            .expect("parse receipt ron"),
        receipt
    );

    let unknown_field_json = json_buf.replacen('{', "{\"rogue_unknown_field\":true,", 1);
    assert!(NarrativeDialogueDeltaPatch::from_json_str(&unknown_field_json).is_err());
}
