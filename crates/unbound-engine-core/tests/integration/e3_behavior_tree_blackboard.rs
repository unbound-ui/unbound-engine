use unbound_engine_core::{
    BehaviorTree, BehaviorTreeBuilder, BehaviorTreeRunner, Blackboard, BlackboardError,
    BlackboardKey, BlackboardValueKind, BtError, BtGuardContext, BtParallelPolicy, BtRepeatMode,
    BtStatus, BtTickContext, EvictionPolicy, GameplayTag, PieParticipant, SnapshotTimeline,
    TimeMachineParticipant,
    TimelineConfig, Vec2, Vec3, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};

#[derive(Default)]
struct AgentSim {
    allow_work: bool,
    emergency: bool,
    abort_events: Vec<&'static str>,
    completed_cycles: u64,
    ticks_executed: u64,
}

fn key_stage() -> BlackboardKey<u64> {
    BlackboardKey::<u64>::new("work.stage").expect("stage key")
}

fn key_energy() -> BlackboardKey<f64> {
    BlackboardKey::<f64>::new("agent.energy").expect("energy key")
}

fn key_pos() -> BlackboardKey<Vec3> {
    BlackboardKey::<Vec3>::new("agent.pos").expect("pos key")
}

fn key_tag() -> BlackboardKey<GameplayTag> {
    BlackboardKey::<GameplayTag>::new("agent.mode").expect("tag key")
}

fn guard_emergency(ctx: &BtGuardContext<'_, AgentSim>) -> bool {
    ctx.user.emergency
}

fn guard_work_allowed(ctx: &BtGuardContext<'_, AgentSim>) -> bool {
    ctx.user.allow_work
}

fn action_emergency_handle(ctx: &mut BtTickContext<'_, AgentSim>) -> BtStatus {
    ctx.user.ticks_executed += 1;
    let tag = GameplayTag::new("state.emergency").expect("tag");
    ctx.blackboard.set(&key_tag(), tag).expect("set tag");
    BtStatus::Success
}

fn action_three_tick_work(ctx: &mut BtTickContext<'_, AgentSim>) -> BtStatus {
    ctx.user.ticks_executed += 1;
    let next = ctx.blackboard.get(&key_stage()).expect("get").unwrap_or(0) + 1;
    ctx.blackboard.set(&key_stage(), next).expect("set");
    let energy = ctx
        .blackboard
        .get(&key_energy())
        .expect("get energy")
        .unwrap_or(10.0);
    ctx.blackboard
        .set(&key_energy(), energy - 1.0)
        .expect("set energy");
    if next >= 3 {
        ctx.blackboard.set(&key_stage(), 0).expect("reset stage");
        ctx.user.completed_cycles += 1;
        BtStatus::Success
    } else {
        BtStatus::Running
    }
}

fn abort_three_tick_work(ctx: &mut BtTickContext<'_, AgentSim>) {
    let _ = ctx.blackboard.set(&key_stage(), 0);
    ctx.user.abort_events.push("three_tick_work");
}

fn action_commit(ctx: &mut BtTickContext<'_, AgentSim>) -> BtStatus {
    ctx.user.ticks_executed += 1;
    let pos = ctx
        .blackboard
        .get(&key_pos())
        .expect("get pos")
        .unwrap_or(Vec3::ZERO);
    ctx.blackboard
        .set(&key_pos(), pos + Vec3::new(1.0, 0.0, 0.0))
        .expect("set pos");
    BtStatus::Success
}

fn action_fail_twice_then_succeed(ctx: &mut BtTickContext<'_, AgentSim>) -> BtStatus {
    let attempts_key = BlackboardKey::<u64>::new("retry.attempts").expect("key");
    let attempts = ctx.blackboard.get(&attempts_key).expect("get").unwrap_or(0) + 1;
    ctx.blackboard.set(&attempts_key, attempts).expect("set");
    if attempts >= 3 {
        BtStatus::Success
    } else {
        BtStatus::Failure
    }
}

fn action_always_running(ctx: &mut BtTickContext<'_, AgentSim>) -> BtStatus {
    ctx.user.ticks_executed += 1;
    BtStatus::Running
}

fn abort_always_running(ctx: &mut BtTickContext<'_, AgentSim>) {
    ctx.user.abort_events.push("always_running");
}

fn build_complex_tree() -> (
    BehaviorTree<AgentSim>,
    unbound_engine_core::BtNodeId,
    unbound_engine_core::BtNodeId,
) {
    let mut builder = BehaviorTreeBuilder::<AgentSim>::new();
    let emergency_act = builder.action("emergency_act", action_emergency_handle);
    let emergency_cd = builder.cooldown("emergency_cd", emergency_act, 0.4, false);
    let emergency_guard = builder.guard("emergency_guard", emergency_cd, guard_emergency, true);

    let work_act =
        builder.action_with_abort("work_act", action_three_tick_work, abort_three_tick_work);
    let commit_act = builder.action("commit_act", action_commit);
    let commit_cd = builder.cooldown("commit_cd", commit_act, 0.25, false);
    let work_seq = builder.sequence("work_seq", vec![work_act, commit_cd], true);
    let work_guard = builder.guard("work_guard", work_seq, guard_work_allowed, true);

    let root = builder.selector("root_selector", vec![emergency_guard, work_guard], false);
    let tree = builder.build(root).expect("valid tree");
    (tree, emergency_cd, commit_cd)
}

#[test]
fn bt_running_interrupt_resume_and_cooldown_preservation() {
    let (mut tree, emergency_cd, commit_cd) = build_complex_tree();
    let mut bb = Blackboard::new();
    let mut sim = AgentSim {
        allow_work: true,
        emergency: false,
        ..AgentSim::default()
    };

    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t1"),
        BtStatus::Running
    );
    assert_eq!(bb.get(&key_stage()).expect("get"), Some(1));

    sim.emergency = true;
    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t2"),
        BtStatus::Success
    );
    assert_eq!(sim.abort_events, vec!["three_tick_work"]);
    assert_eq!(bb.get(&key_stage()).expect("get"), Some(0));
    assert_eq!(tree.cooldown_remaining(emergency_cd), Some(0.4));

    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t3"),
        BtStatus::Running
    );
    assert!((tree.cooldown_remaining(emergency_cd).expect("cd") - 0.3).abs() < 1e-12);

    let aborted = tree.abort_running(&mut bb, &mut sim);
    assert!(aborted >= 1);
    assert_eq!(sim.abort_events.len(), 2);
    assert!((tree.cooldown_remaining(emergency_cd).expect("cd") - 0.3).abs() < 1e-12);

    sim.emergency = false;
    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t4"),
        BtStatus::Running
    );
    tree.pause();
    assert_eq!(tree.tick(0.1, &mut bb, &mut sim), Err(BtError::TreePaused));
    tree.resume();

    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t5"),
        BtStatus::Running
    );
    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t6"),
        BtStatus::Success
    );
    assert_eq!(sim.completed_cycles, 1);
    assert_eq!(tree.cooldown_remaining(commit_cd), Some(0.25));
    assert_eq!(tree.cooldown_remaining(emergency_cd), Some(0.0));
}

#[test]
fn bt_parallel_threshold_repeater_and_inverter_integration() {
    let mut builder = BehaviorTreeBuilder::<AgentSim>::new();
    let retry = builder.action("retry", action_fail_twice_then_succeed);
    let until_ok = builder.repeater("until_ok", retry, BtRepeatMode::UntilSuccess);
    let stuck = builder.action_with_abort("stuck", action_always_running, abort_always_running);
    let always_ok = builder.action("always_ok", action_commit);
    let par = builder.parallel(
        "par_thresh",
        vec![until_ok, stuck, always_ok],
        BtParallelPolicy::Threshold {
            success_threshold: 2,
            failure_threshold: 2,
        },
    );
    let inv = builder.inverter("inv_root", par);
    let mut tree = builder.build(inv).expect("tree");

    let mut bb = Blackboard::new();
    let mut sim = AgentSim::default();

    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t1"),
        BtStatus::Running
    );
    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t2"),
        BtStatus::Running
    );
    assert_eq!(
        tree.tick(0.1, &mut bb, &mut sim).expect("t3"),
        BtStatus::Failure
    );
    assert_eq!(sim.abort_events, vec!["always_running"]);
}

#[test]
fn blackboard_strong_typing_and_canonical_determinism() {
    let mut bb_a = Blackboard::new();
    let mut bb_b = Blackboard::new();

    let k_f = BlackboardKey::<f64>::new("scalar").expect("key");
    let k_v2 = BlackboardKey::<Vec2>::new("vec2").expect("key");
    let k_v3 = BlackboardKey::<Vec3>::new("vec3").expect("key");
    let k_tag = BlackboardKey::<GameplayTag>::new("tag").expect("key");
    let k_wrong = BlackboardKey::<u64>::new("scalar").expect("key");

    let tag = GameplayTag::new("ai.patrol").expect("tag");

    bb_a.set(&k_f, 0.0).expect("set");
    bb_a.set(&k_v2, Vec2::new(0.0, -3.5)).expect("set");
    bb_a.set(&k_v3, Vec3::new(1.0, 0.0, 2.0)).expect("set");
    bb_a.set(&k_tag, tag.clone()).expect("set");

    bb_b.set(&k_tag, tag).expect("set");
    bb_b.set(&k_v3, Vec3::new(1.0, -0.0, 2.0)).expect("set");
    bb_b.set(&k_v2, Vec2::new(-0.0, -3.5)).expect("set");
    bb_b.set(&k_f, -0.0).expect("set");

    assert_eq!(bb_a.state_hash(), bb_b.state_hash());
    assert_eq!(
        bb_a.get(&k_wrong),
        Err(BlackboardError::TypeMismatch {
            key: "scalar".to_owned(),
            expected: BlackboardValueKind::U64,
            actual: BlackboardValueKind::F64,
        })
    );
}

#[test]
fn pie_rollback_and_time_machine_dual_run_determinism() {
    fn run_dual_episode() -> (Vec<[u8; 32]>, [u8; 32]) {
        let (tree, _, _) = build_complex_tree();
        let mut runner = BehaviorTreeRunner::new(tree, Blackboard::new());
        let mut sim = AgentSim {
            allow_work: true,
            emergency: false,
            ..AgentSim::default()
        };
        let mut hashes = Vec::new();
        for step in 0..16_u64 {
            sim.emergency = step == 2 || step == 9;
            sim.allow_work = step != 6;
            let _ = runner.tick(0.1, &mut sim).expect("tick");
            hashes.push(runner.state_hash());
        }
        (hashes, runner.state_hash())
    }

    let (hashes_a, final_a) = run_dual_episode();
    let (hashes_b, final_b) = run_dual_episode();
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(final_a, final_b);

    let (mut tree, _, _) = build_complex_tree();
    let mut bb = Blackboard::new();
    let mut sim = AgentSim {
        allow_work: true,
        emergency: false,
        ..AgentSim::default()
    };
    let _ = tree.tick(0.1, &mut bb, &mut sim).expect("t1");
    let tree_before = tree.state_hash();
    let bb_before = bb.state_hash();
    tree.capture_pie_snapshot();
    bb.capture_pie_snapshot();

    let _ = tree.tick(0.1, &mut bb, &mut sim).expect("t2");
    assert_ne!(tree.state_hash(), tree_before);
    assert_ne!(bb.state_hash(), bb_before);

    tree.reset_pie_state();
    bb.reset_pie_state();
    tree.restore_pie_snapshot();
    bb.restore_pie_snapshot();
    assert_eq!(tree.state_hash(), tree_before);
    assert_eq!(bb.state_hash(), bb_before);

    let (tree_tm, _, _) = build_complex_tree();
    let mut runner = BehaviorTreeRunner::new(tree_tm, Blackboard::new());
    let mut sim_tm = AgentSim {
        allow_work: true,
        emergency: false,
        ..AgentSim::default()
    };
    let config = TimelineConfig::new(1, 16, 1024 * 1024, EvictionPolicy::RingOldest, false);
    let mut timeline = SnapshotTimeline::new(1, config).expect("timeline");

    let _ = runner.tick(0.1, &mut sim_tm).expect("tm t1");
    let _ = runner.tick(0.1, &mut sim_tm).expect("tm t2");
    let expected_hash = runner.state_hash();

    let keyframe = {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut runner];
        capture_keyframe_from_participants(2, &mut participants).expect("capture keyframe")
    };
    timeline.record_keyframe(keyframe).expect("record keyframe");

    runner.capture_pie_snapshot();
    let _ = runner.tick(0.1, &mut sim_tm).expect("tm t3");
    let _ = runner.tick(0.1, &mut sim_tm).expect("tm t4");
    assert_ne!(runner.state_hash(), expected_hash);

    runner.reset_pie_state();
    runner.restore_pie_snapshot();
    assert_eq!(runner.state_hash(), expected_hash);

    let _ = runner.tick(0.1, &mut sim_tm).expect("tm t5");
    assert_ne!(runner.state_hash(), expected_hash);

    let saved_kf = timeline
        .nearest_keyframe_at_or_before(2)
        .expect("saved keyframe")
        .clone();
    let restored_world_hash = {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut runner];
        restore_keyframe_to_participants(&saved_kf, &mut participants).expect("restore keyframe")
    };
    assert_eq!(restored_world_hash, saved_kf.world_hash);
    assert_eq!(runner.state_hash(), expected_hash);
}
