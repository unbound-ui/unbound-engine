use std::collections::BTreeMap;

use unbound_engine_persist::{
    ChainVerificationError, CheckpointId, CompactionPolicy, DeltaOp, SaveDeltaCheckpointChain,
    SaveDeltaCheckpointError, SaveStateMap, compute_state_digest_hex, diff_save_states,
};

fn build_initial_world_state() -> SaveStateMap {
    let mut state = BTreeMap::new();
    state.insert("player.hp".to_owned(), "100".to_owned());
    state.insert("player.mp".to_owned(), "50".to_owned());
    state.insert("player.zone".to_owned(), "village_gate".to_owned());
    state.insert("quest.prologue".to_owned(), "in_progress".to_owned());
    state.insert("world.weather".to_owned(), "clear".to_owned());
    state
}

#[test]
fn integration_baseline_multi_step_delta_and_branch_materialization() {
    let mut chain = SaveDeltaCheckpointChain::new_with_note(
        0,
        build_initial_world_state(),
        Some("genesis-save".to_owned()),
    );

    let cp1 = chain
        .append_delta(
            100,
            vec![
                DeltaOp::upsert("player.hp", "88"),
                DeltaOp::upsert("inventory.torch", "2"),
            ],
        )
        .expect("cp1");
    let cp2 = chain
        .append_delta(
            200,
            vec![
                DeltaOp::remove("quest.prologue"),
                DeltaOp::upsert("quest.chapter1", "started"),
                DeltaOp::upsert("player.zone", "sunken_ruins"),
            ],
        )
        .expect("cp2");

    // Branch from cp1 into an alternate timeline.
    let cp_branch = chain
        .append_delta_from(
            cp1,
            250,
            vec![
                DeltaOp::upsert("player.zone", "harbor_docks"),
                DeltaOp::upsert("world.weather", "storm"),
            ],
            Some("alt-harbor-branch".to_owned()),
        )
        .expect("branch");

    chain.set_bookmark("ruins_main", cp2).expect("bookmark");
    chain
        .set_bookmark("harbor_alt", cp_branch)
        .expect("bookmark");

    let report = chain.verify_chain().expect("full tree valid");
    assert_eq!(report.verified_frames, 4);
    assert_eq!(report.head_id, cp_branch);
    assert_eq!(report.bookmark_count, 2);

    let ruins_state = chain.materialize_bookmark("ruins_main").expect("ruins");
    assert_eq!(
        ruins_state.get("player.zone").map(String::as_str),
        Some("sunken_ruins")
    );
    assert!(!ruins_state.contains_key("quest.prologue"));
    assert_eq!(
        ruins_state.get("quest.chapter1").map(String::as_str),
        Some("started")
    );

    let harbor_state = chain.materialize_head().expect("harbor");
    assert_eq!(
        harbor_state.get("player.zone").map(String::as_str),
        Some("harbor_docks")
    );
    assert_eq!(
        harbor_state.get("world.weather").map(String::as_str),
        Some("storm")
    );
    assert_eq!(
        harbor_state.get("quest.prologue").map(String::as_str),
        Some("in_progress")
    );

    // Tick lookup along active lineage resolves cp1 for tick 150.
    let tick_state = chain.materialize_at_tick(150).expect("tick 150");
    assert_eq!(tick_state, chain.materialize_at(cp1).expect("cp1"));

    // State diff helper roundtrip.
    let mut next_state = harbor_state.clone();
    next_state.insert("player.hp".to_owned(), "100".to_owned());
    next_state.remove("inventory.torch");
    let diff = diff_save_states(&harbor_state, &next_state);
    assert_eq!(
        diff,
        vec![
            DeltaOp::remove("inventory.torch"),
            DeltaOp::upsert("player.hp", "100"),
        ]
    );
    let cp_diff = chain
        .append_state_diff(300, &next_state, Some("healed".to_owned()))
        .expect("append_state_diff");
    assert_eq!(chain.materialize_at(cp_diff).expect("mat diff"), next_state);
}

#[test]
fn integration_tampering_and_broken_chain_detection() {
    let mut chain = SaveDeltaCheckpointChain::new(0, build_initial_world_state());
    let cp1 = chain
        .append_delta(10, vec![DeltaOp::upsert("player.hp", "75")])
        .expect("cp1");
    let cp2 = chain
        .append_delta(20, vec![DeltaOp::upsert("player.hp", "40")])
        .expect("cp2");

    let canonical = chain.to_canonical_ron_string().expect("serialize");

    // 1. Tamper with a delta value in serialized RON -> must pinpoint cp1 ContentHashMismatch.
    let tampered_val = canonical.replacen("\"75\"", "\"999\"", 1);
    let err = SaveDeltaCheckpointChain::from_canonical_ron_str(&tampered_val)
        .expect_err("tampered payload must fail");
    assert!(matches!(
        err,
        SaveDeltaCheckpointError::Verification(
            ChainVerificationError::ContentHashMismatch { id, .. }
        ) if id == cp1
    ));

    // 2. Tamper with cp2's chain_hash -> must pinpoint cp2 ChainHashMismatch.
    let cp2_hash = chain.frame(cp2).expect("cp2").chain_hash.clone();
    let tampered_hash = canonical.replacen(
        &cp2_hash,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        1,
    );
    let unverified = SaveDeltaCheckpointChain::parse_canonical_ron_unverified(&tampered_hash)
        .expect("parse unverified");
    let err = unverified
        .verify_chain()
        .expect_err("must detect bad chain hash");
    assert!(matches!(
        err,
        ChainVerificationError::ChainHashMismatch { id, .. } if id == cp2
    ));

    // 3. Broken parent link -> must pinpoint MissingParent.
    let broken_parent = canonical.replacen("parent_id: Some((1))", "parent_id: Some((99))", 1);
    let unverified_parent =
        SaveDeltaCheckpointChain::parse_canonical_ron_unverified(&broken_parent)
            .expect("parse unverified");
    let err = unverified_parent
        .verify_chain()
        .expect_err("must detect missing parent");
    assert!(matches!(
        err,
        ChainVerificationError::MissingParent {
            id,
            parent_id: CheckpointId(99),
        } if id == cp2
    ));
}

#[test]
fn integration_zero_tear_atomic_rollback_and_audit_summary() {
    let mut chain = SaveDeltaCheckpointChain::new(0, build_initial_world_state());
    let cp1 = chain
        .append_delta(
            10,
            vec![
                DeltaOp::upsert("player.hp", "90"),
                DeltaOp::upsert("loot.key", "silver"),
            ],
        )
        .expect("cp1");
    let cp2 = chain
        .append_delta(
            20,
            vec![
                DeltaOp::upsert("player.hp", "20"),
                DeltaOp::upsert("status.poison", "true"),
                DeltaOp::remove("world.weather"),
            ],
        )
        .expect("cp2");
    chain.set_bookmark("safe_room", cp1).expect("bookmark");

    // Create a chain where cp1 is tampered, then attempt rollback_to(cp1):
    // Must fail and leave chain completely untouched (zero tear).
    let raw = chain.to_canonical_ron_string().expect("serialize");
    let cp1_content_hash = chain.frame(cp1).expect("cp1").content_hash.clone();
    let corrupted_ron = raw.replacen(
        &cp1_content_hash,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        1,
    );
    let mut corrupted_chain =
        SaveDeltaCheckpointChain::parse_canonical_ron_unverified(&corrupted_ron).expect("parse");
    let before = corrupted_chain.clone();
    let err = corrupted_chain
        .rollback_to(cp1)
        .expect_err("corrupted target must fail");
    assert!(matches!(
        err,
        SaveDeltaCheckpointError::Verification(
            ChainVerificationError::ContentHashMismatch { id, .. }
        ) if id == cp1
    ));
    assert_eq!(corrupted_chain, before);
    assert_eq!(corrupted_chain.head_id(), cp2);

    // On clean chain, rollback_to_bookmark succeeds atomically with exact audit stats.
    let audit = chain
        .rollback_to_bookmark("safe_room")
        .expect("rollback ok");
    assert_eq!(audit.from_id, cp2);
    assert_eq!(audit.from_tick, 20);
    assert_eq!(audit.to_id, cp1);
    assert_eq!(audit.to_tick, 10);
    assert_eq!(audit.rolled_back_frames, 1);
    // player.hp changed 20 -> 90, world.weather restored -> 2 restored keys
    assert_eq!(audit.restored_keys, 2);
    // status.poison removed -> 1 removed key
    assert_eq!(audit.removed_keys, 1);
    assert_eq!(chain.head_id(), cp1);

    // Verify rollback_to_pruning_future cleans up descendants cleanly.
    let cp3 = chain
        .append_delta(30, vec![DeltaOp::upsert("temp.flag", "1")])
        .expect("cp3");
    assert_eq!(chain.head_id(), cp3);
    let prune_audit = chain
        .rollback_to_pruning_future(cp1)
        .expect("rollback_to_pruning_future");
    assert_eq!(prune_audit.to_id, cp1);
    assert!(chain.frame(cp2).is_none());
    assert!(chain.frame(cp3).is_none());
    chain.verify_chain().expect("valid after prune rollback");
}

#[test]
fn integration_bookmark_protection_compaction_and_byte_determinism() {
    let build_and_compact = || {
        let mut chain = SaveDeltaCheckpointChain::new(0, build_initial_world_state());
        let cp1 = chain
            .append_delta(10, vec![DeltaOp::upsert("turn", "1")])
            .expect("cp1");
        let cp2 = chain
            .append_delta(20, vec![DeltaOp::upsert("turn", "2")])
            .expect("cp2");
        let cp3 = chain
            .append_delta(30, vec![DeltaOp::upsert("turn", "3")])
            .expect("cp3");
        // Create an unbookmarked dead branch off cp1.
        let _dead_branch = chain
            .append_delta_from(cp1, 35, vec![DeltaOp::upsert("dead", "yes")], None)
            .expect("dead");
        // Continue main branch from cp3.
        let cp4 = chain
            .append_delta_from(cp3, 40, vec![DeltaOp::upsert("turn", "4")], None)
            .expect("cp4");
        let cp5 = chain
            .append_delta(50, vec![DeltaOp::upsert("turn", "5")])
            .expect("cp5");

        chain.set_bookmark("chapter_start", cp2).expect("bm");

        let pre_head_state = chain.materialize_head().expect("pre head");
        let pre_bm_state = chain.materialize_bookmark("chapter_start").expect("pre bm");

        let compact_report = chain
            .compact(&CompactionPolicy {
                keep_recent: 2,
                preserve_bookmarked: true,
                prune_unreferenced_branches: true,
            })
            .expect("compact");

        assert_eq!(compact_report.new_baseline_id, cp2);
        assert_eq!(compact_report.folded_frames, 2);
        assert_eq!(compact_report.pruned_branch_frames, 1);
        assert_eq!(
            compact_report.state_digest_before,
            compact_report.state_digest_after
        );
        assert_eq!(chain.head_id(), cp5);
        assert_eq!(chain.frame(cp4).expect("cp4").tick, 40);
        assert_eq!(chain.materialize_head().expect("post head"), pre_head_state);
        assert_eq!(
            chain
                .materialize_bookmark("chapter_start")
                .expect("post bm"),
            pre_bm_state
        );
        assert_eq!(
            compute_state_digest_hex(&pre_head_state),
            compact_report.state_digest_after
        );

        let diag = chain.diagnostics().expect("diagnostics");
        assert_eq!(diag.total_frames, 4);
        assert_eq!(diag.active_lineage_length, 4);
        assert_eq!(diag.bookmark_count, 1);
        assert!(diag.compression_ratio_permille < 1000);

        let ron = chain.to_canonical_ron_string().expect("ron");
        assert!(!ron.contains('\r'));
        let roundtripped =
            SaveDeltaCheckpointChain::from_canonical_ron_bytes(ron.as_bytes()).expect("roundtrip");
        assert_eq!(roundtripped, chain);
        ron
    };

    let run_a = build_and_compact();
    let run_b = build_and_compact();
    assert_eq!(run_a, run_b);
}
