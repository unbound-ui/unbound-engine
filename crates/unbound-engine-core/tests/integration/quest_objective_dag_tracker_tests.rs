use unbound_engine_core::{
    ObjectiveId, ObjectiveProgress, ObjectiveSpec, ObjectiveState, PieParticipant,
    PrerequisiteGate, QUEST_OBJECTIVE_DAG_TRACKER_HASH_DOMAIN, QuestDagError,
    QuestObjectiveDagTracker,
};

fn make_spec(
    id: u64,
    target_count: u32,
    gate: PrerequisiteGate,
    prerequisites: &[u64],
    mutually_exclusive_with: &[u64],
    optional: bool,
) -> ObjectiveSpec {
    ObjectiveSpec {
        id: ObjectiveId(id),
        target_count,
        gate,
        prerequisites: prerequisites.iter().copied().map(ObjectiveId).collect(),
        mutually_exclusive_with: mutually_exclusive_with
            .iter()
            .copied()
            .map(ObjectiveId)
            .collect(),
        optional,
    }
}

#[test]
fn all_of_and_any_of_gates_unlock_deterministically() {
    let specs = vec![
        make_spec(1, 2, PrerequisiteGate::AllOf, &[], &[], false),
        make_spec(2, 1, PrerequisiteGate::AllOf, &[], &[], false),
        make_spec(3, 1, PrerequisiteGate::AllOf, &[1, 2], &[], false),
        make_spec(4, 1, PrerequisiteGate::AnyOf, &[1, 2], &[], false),
        make_spec(5, 1, PrerequisiteGate::AllOf, &[3, 4], &[], false),
    ];

    let mut tracker = QuestObjectiveDagTracker::new(specs).expect("valid quest dag");
    assert_eq!(
        tracker.active_objectives(),
        vec![ObjectiveId(1), ObjectiveId(2)]
    );

    assert_eq!(tracker.advance(ObjectiveId(1), 1), Ok(Vec::new()));
    assert_eq!(
        tracker.progress(ObjectiveId(3)).map(|p| p.state),
        Some(ObjectiveState::Locked)
    );
    assert_eq!(
        tracker.progress(ObjectiveId(4)).map(|p| p.state),
        Some(ObjectiveState::Locked)
    );

    // Completing objective 1 unlocks AnyOf(4) but not AllOf(3).
    let changed = tracker
        .advance(ObjectiveId(1), 1)
        .expect("complete objective 1");
    assert_eq!(changed, vec![ObjectiveId(1), ObjectiveId(4)]);
    assert_eq!(
        tracker.active_objectives(),
        vec![ObjectiveId(2), ObjectiveId(4)]
    );
    assert_eq!(
        tracker.progress(ObjectiveId(3)).map(|p| p.state),
        Some(ObjectiveState::Locked)
    );

    // Completing objective 2 unlocks AllOf(3).
    let changed = tracker
        .advance(ObjectiveId(2), 1)
        .expect("complete objective 2");
    assert_eq!(changed, vec![ObjectiveId(2), ObjectiveId(3)]);
    assert_eq!(
        tracker.active_objectives(),
        vec![ObjectiveId(3), ObjectiveId(4)]
    );

    // Completing 3 and 4 unlocks 5.
    assert_eq!(tracker.advance(ObjectiveId(3), 1), Ok(vec![ObjectiveId(3)]));
    assert_eq!(
        tracker.advance(ObjectiveId(4), 1),
        Ok(vec![ObjectiveId(4), ObjectiveId(5)])
    );
    assert_eq!(tracker.active_objectives(), vec![ObjectiveId(5)]);
}

#[test]
fn mutually_exclusive_branch_cancels_rival_and_cascades_unsatisfiable_downstream() {
    let specs = vec![
        make_spec(10, 1, PrerequisiteGate::AllOf, &[], &[], false),
        // Two mutually exclusive faction branches unlocked by 10
        make_spec(20, 1, PrerequisiteGate::AllOf, &[10], &[30], false),
        make_spec(30, 1, PrerequisiteGate::AllOf, &[10], &[20], false),
        // Downstream exclusive to branch 30
        make_spec(31, 1, PrerequisiteGate::AllOf, &[30], &[], false),
        make_spec(32, 1, PrerequisiteGate::AllOf, &[31], &[], false),
        // Shared finale accepting either 20 or 32
        make_spec(40, 1, PrerequisiteGate::AnyOf, &[20, 32], &[], false),
    ];

    let mut tracker = QuestObjectiveDagTracker::new(specs).expect("valid branching dag");
    let unlocked = tracker.advance(ObjectiveId(10), 1).expect("complete root");
    assert_eq!(
        unlocked,
        vec![ObjectiveId(10), ObjectiveId(20), ObjectiveId(30)]
    );

    // Completing branch 20 cancels 30, cascades cancellation to 31 and 32, and unlocks 40.
    let changed = tracker
        .advance(ObjectiveId(20), 1)
        .expect("complete branch 20");
    assert_eq!(
        changed,
        vec![
            ObjectiveId(20),
            ObjectiveId(30),
            ObjectiveId(31),
            ObjectiveId(32),
            ObjectiveId(40),
        ]
    );

    assert_eq!(
        tracker.progress(ObjectiveId(30)).map(|p| p.state),
        Some(ObjectiveState::Cancelled)
    );
    assert_eq!(
        tracker.progress(ObjectiveId(31)).map(|p| p.state),
        Some(ObjectiveState::Cancelled)
    );
    assert_eq!(
        tracker.progress(ObjectiveId(32)).map(|p| p.state),
        Some(ObjectiveState::Cancelled)
    );
    assert_eq!(
        tracker.progress(ObjectiveId(40)).map(|p| p.state),
        Some(ObjectiveState::Active)
    );
    assert_eq!(tracker.active_objectives(), vec![ObjectiveId(40)]);
    assert_eq!(
        tracker.advance(ObjectiveId(30), 1),
        Err(QuestDagError::NotActive(ObjectiveId(30)))
    );
}

#[test]
fn failure_propagation_respects_optional_prerequisites_and_any_of_fallbacks() {
    let specs = vec![
        // Required root 1, optional root 2, backup root 3
        make_spec(1, 1, PrerequisiteGate::AllOf, &[], &[], false),
        make_spec(2, 1, PrerequisiteGate::AllOf, &[], &[], true),
        make_spec(3, 1, PrerequisiteGate::AllOf, &[], &[], false),
        // 10 requires 1 (required) and 2 (optional): failing 2 must NOT cancel 10
        make_spec(10, 1, PrerequisiteGate::AllOf, &[1, 2], &[], false),
        // 11 requires 1 and 3 (both required): failing 3 MUST cancel 11 and downstream 12
        make_spec(11, 1, PrerequisiteGate::AllOf, &[1, 3], &[], false),
        make_spec(12, 1, PrerequisiteGate::AllOf, &[11], &[], false),
        // 13 is AnyOf [2, 3]: failing 2 leaves 3 alive; failing 3 too cancels 13
        make_spec(13, 1, PrerequisiteGate::AnyOf, &[2, 3], &[], false),
    ];

    let mut tracker = QuestObjectiveDagTracker::new(specs).expect("valid dag");

    // Fail optional objective 2 -> 10 stays Locked, 13 stays Locked (3 still active).
    let changed = tracker
        .fail_objective(ObjectiveId(2))
        .expect("fail optional 2");
    assert_eq!(changed, vec![ObjectiveId(2)]);
    assert_eq!(
        tracker.progress(ObjectiveId(10)).map(|p| p.state),
        Some(ObjectiveState::Locked)
    );
    assert_eq!(
        tracker.progress(ObjectiveId(13)).map(|p| p.state),
        Some(ObjectiveState::Locked)
    );

    // Complete objective 1 -> 10 unlocks because optional 2 already resolved.
    let changed = tracker
        .advance(ObjectiveId(1), 1)
        .expect("complete required 1");
    assert_eq!(changed, vec![ObjectiveId(1), ObjectiveId(10)]);
    assert_eq!(
        tracker.progress(ObjectiveId(10)),
        Some(ObjectiveProgress {
            id: ObjectiveId(10),
            state: ObjectiveState::Active,
            current_count: 0,
            target_count: 1,
        })
    );

    // Fail required objective 3 -> cancels 11, 12, and 13 (no remaining AnyOf candidate).
    let changed = tracker
        .fail_objective(ObjectiveId(3))
        .expect("fail required 3");
    assert_eq!(
        changed,
        vec![
            ObjectiveId(3),
            ObjectiveId(11),
            ObjectiveId(12),
            ObjectiveId(13),
        ]
    );
    assert_eq!(
        tracker.progress(ObjectiveId(11)).map(|p| p.state),
        Some(ObjectiveState::Cancelled)
    );
    assert_eq!(
        tracker.progress(ObjectiveId(12)).map(|p| p.state),
        Some(ObjectiveState::Cancelled)
    );
    assert_eq!(
        tracker.progress(ObjectiveId(13)).map(|p| p.state),
        Some(ObjectiveState::Cancelled)
    );
}

#[test]
fn permutation_invariance_domain_isolation_and_pie_zero_leak_roundtrip() {
    assert_eq!(
        QUEST_OBJECTIVE_DAG_TRACKER_HASH_DOMAIN,
        b"unbound.core.quest_objective_dag_tracker.v1"
    );

    let specs_forward = vec![
        make_spec(1, 3, PrerequisiteGate::AllOf, &[], &[], false),
        make_spec(2, 2, PrerequisiteGate::AllOf, &[1], &[3], false),
        make_spec(3, 2, PrerequisiteGate::AllOf, &[1], &[2], false),
        make_spec(4, 1, PrerequisiteGate::AnyOf, &[2, 3], &[], false),
    ];
    let mut specs_reversed = specs_forward.clone();
    specs_reversed.reverse();

    let fresh = QuestObjectiveDagTracker::new(specs_forward).expect("fresh");
    let fresh_hash = fresh.state_hash();
    assert_eq!(fresh.state_hash_hex().len(), 64);

    let mut tracker = QuestObjectiveDagTracker::new(specs_reversed).expect("reversed");
    assert_eq!(tracker.participant_name(), "quest_objective_dag_tracker");
    assert_eq!(tracker.state_hash(), fresh_hash);

    // Advance before PIE capture
    assert_eq!(tracker.advance(ObjectiveId(1), 2), Ok(Vec::new()));
    let pre_pie_hash = tracker.state_hash();
    assert_ne!(pre_pie_hash, fresh_hash);

    // Capture PIE snapshot, mutate heavily during PIE
    tracker.capture_pie_snapshot();
    assert_eq!(
        tracker.advance(ObjectiveId(1), 1),
        Ok(vec![ObjectiveId(1), ObjectiveId(2), ObjectiveId(3)])
    );
    assert_eq!(
        tracker.advance(ObjectiveId(2), 2),
        Ok(vec![ObjectiveId(2), ObjectiveId(3), ObjectiveId(4)])
    );
    assert_ne!(tracker.state_hash(), pre_pie_hash);

    // Reset PIE state returns to exact initial graph state
    tracker.reset_pie_state();
    assert_eq!(tracker.active_objectives(), vec![ObjectiveId(1)]);
    assert_eq!(
        tracker.progress(ObjectiveId(1)),
        Some(ObjectiveProgress {
            id: ObjectiveId(1),
            state: ObjectiveState::Active,
            current_count: 0,
            target_count: 3,
        })
    );
    assert_eq!(tracker.state_hash(), fresh_hash);

    // Restore PIE snapshot returns bit-for-bit to pre-PIE state
    tracker.restore_pie_snapshot();
    assert_eq!(tracker.state_hash(), pre_pie_hash);
    assert_eq!(
        tracker.progress(ObjectiveId(1)),
        Some(ObjectiveProgress {
            id: ObjectiveId(1),
            state: ObjectiveState::Active,
            current_count: 2,
            target_count: 3,
        })
    );

    // Direct reset_for_pie returns to exact fresh hash
    tracker.reset_for_pie();
    assert_eq!(tracker.state_hash(), fresh_hash);
    assert_eq!(tracker.active_objectives(), vec![ObjectiveId(1)]);
}
