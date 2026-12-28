use unbound_engine_core::{
    DEFAULT_MAX_TRANSITION_CHAIN_DEPTH, DeterministicHash, PieParticipant, ScheduleDag,
    ScheduleTieBreak, StateDefinition, StateId, StateLayerId, StateLifecyclePhase,
    StateScheduleError, StateScheduleOrchestrator, StateTransitionOp, TransitionArbitrationPolicy,
};

fn sid(name: &str) -> StateId {
    StateId::new(name).expect("valid state id")
}

fn lid(name: &str) -> StateLayerId {
    StateLayerId::new(name).expect("valid layer id")
}

fn build_demo_orchestrator(
    policy: TransitionArbitrationPolicy,
    max_chain_depth: usize,
) -> StateScheduleOrchestrator {
    let mut orch =
        StateScheduleOrchestrator::new(policy, ScheduleTieBreak::Lexicographical, max_chain_depth)
            .expect("create orchestrator");
    let app = lid("app");
    let mode = lid("mode");
    let combat = lid("combat");

    orch.register_primary_state(sid("Boot"), app.clone())
        .expect("Boot");
    orch.register_primary_state(sid("MainMenu"), app.clone())
        .expect("MainMenu");
    orch.register_primary_state(sid("Playing"), app.clone())
        .expect("Playing");
    orch.register_primary_state(sid("PauseOverlay"), app.clone())
        .expect("PauseOverlay");
    orch.register_primary_state(sid("GameOver"), app)
        .expect("GameOver");

    orch.register_substate(sid("WorldSim"), mode.clone(), sid("Playing"), true)
        .expect("WorldSim");
    orch.register_substate(sid("Hud"), mode, sid("Playing"), true)
        .expect("Hud");
    orch.register_substate(sid("BossEncounter"), combat.clone(), sid("WorldSim"), false)
        .expect("BossEncounter");
    orch.register_substate(sid("PhaseTwo"), combat, sid("BossEncounter"), true)
        .expect("PhaseTwo");

    orch.register_state(StateDefinition::substate(
        sid("ScoreBoard"),
        lid("summary"),
        sid("GameOver"),
        true,
    ))
    .expect("ScoreBoard");

    orch
}

#[test]
fn primary_and_nested_substate_cascade_follows_exact_lifecycle_and_dag_order() {
    let mut orch = build_demo_orchestrator(
        TransitionArbitrationPolicy::LastWins,
        DEFAULT_MAX_TRANSITION_CHAIN_DEPTH,
    );

    let mut update_world_dag = ScheduleDag::new();
    update_world_dag.add_system("physics").expect("physics");
    update_world_dag.add_system("ai").expect("ai");
    update_world_dag.add_system("damage").expect("damage");
    update_world_dag
        .add_edge("physics", "ai")
        .add_edge("ai", "damage");
    orch.bind_dag(
        StateLifecyclePhase::OnUpdate(sid("WorldSim")),
        update_world_dag,
    )
    .expect("bind update dag");

    for (phase, sys) in [
        (
            StateLifecyclePhase::OnExit(sid("PhaseTwo")),
            "exit_phase_two",
        ),
        (
            StateLifecyclePhase::OnExit(sid("BossEncounter")),
            "exit_boss_encounter",
        ),
        (StateLifecyclePhase::OnExit(sid("Hud")), "exit_hud"),
        (
            StateLifecyclePhase::OnExit(sid("WorldSim")),
            "exit_world_sim",
        ),
        (StateLifecyclePhase::OnExit(sid("Playing")), "exit_playing"),
        (
            StateLifecyclePhase::OnTransition {
                from: sid("Playing"),
                to: sid("GameOver"),
            },
            "transition_playing_to_gameover",
        ),
        (
            StateLifecyclePhase::OnEnter(sid("GameOver")),
            "enter_gameover",
        ),
        (
            StateLifecyclePhase::OnEnter(sid("ScoreBoard")),
            "enter_scoreboard",
        ),
        (
            StateLifecyclePhase::OnUpdate(sid("GameOver")),
            "update_gameover",
        ),
        (
            StateLifecyclePhase::OnUpdate(sid("ScoreBoard")),
            "update_scoreboard",
        ),
    ] {
        orch.bind_system(phase, sys).expect("bind phase system");
    }

    orch.request_replace(sid("Playing"), 0, "start_game")
        .expect("start Playing");
    let frame1 = orch.step_frame(1).expect("frame 1");
    assert_eq!(
        frame1.ordered_system_names(),
        vec!["physics", "ai", "damage"]
    );
    assert_eq!(frame1.batches[0].plan.wave_count(), 3);

    orch.request_enter_substate(sid("BossEncounter"), 0, "spawn_boss")
        .expect("enter boss");
    let _ = orch.step_frame(2).expect("frame 2");
    assert_eq!(
        orch.active_substates(),
        vec![
            sid("Hud"),
            sid("WorldSim"),
            sid("BossEncounter"),
            sid("PhaseTwo"),
        ]
    );

    orch.request_replace(sid("GameOver"), 0, "player_died")
        .expect("replace GameOver");
    let frame3 = orch.step_frame(3).expect("frame 3");
    assert_eq!(
        frame3.ordered_system_names(),
        vec![
            "exit_phase_two",
            "exit_boss_encounter",
            "exit_hud",
            "exit_world_sim",
            "exit_playing",
            "transition_playing_to_gameover",
            "enter_gameover",
            "enter_scoreboard",
            "update_gameover",
            "update_scoreboard",
        ]
    );
    assert_eq!(frame3.audits.len(), 1);
    assert_eq!(
        frame3.audits[0].exited_substates,
        vec![
            sid("PhaseTwo"),
            sid("BossEncounter"),
            sid("Hud"),
            sid("WorldSim"),
        ]
    );
    assert_eq!(frame3.audits[0].entered_substates, vec![sid("ScoreBoard")]);
}

#[test]
fn state_stack_push_pop_and_error_guards_work_across_nested_overlays() {
    let mut orch = build_demo_orchestrator(TransitionArbitrationPolicy::LastWins, 8);
    orch.register_primary_state(sid("SettingsModal"), lid("app"))
        .expect("SettingsModal");

    orch.request_replace(sid("Playing"), 0, "boot")
        .expect("boot Playing");
    let _ = orch.step_frame(1).expect("frame 1");

    orch.request_pop(0, "bad_pop").expect("enqueue bad pop");
    let pop_err = orch.step_frame(2).expect_err("cannot pop root");
    assert_eq!(
        pop_err,
        StateScheduleError::CannotPopStack { current_depth: 1 }
    );
    orch.queue_mut().clear();

    orch.request_enter_substate(sid("BossEncounter"), 0, "boss")
        .expect("boss");
    let _ = orch.step_frame(3).expect("frame 3");
    let expected_substates = orch.active_substates();

    orch.request_push(sid("PauseOverlay"), 0, "pause")
        .expect("push pause");
    let _ = orch.step_frame(4).expect("frame 4");
    assert_eq!(
        orch.active_stack(),
        vec![sid("Playing"), sid("PauseOverlay")]
    );
    assert!(orch.active_substates().is_empty());

    orch.request_push(sid("SettingsModal"), 0, "open_settings")
        .expect("push settings");
    let _ = orch.step_frame(5).expect("frame 5");
    assert_eq!(
        orch.active_stack(),
        vec![sid("Playing"), sid("PauseOverlay"), sid("SettingsModal")]
    );

    orch.request_pop(0, "close_settings").expect("pop settings");
    let _ = orch.step_frame(6).expect("frame 6");
    assert_eq!(
        orch.active_stack(),
        vec![sid("Playing"), sid("PauseOverlay")]
    );

    orch.request_pop(0, "resume").expect("pop pause");
    let resume_plan = orch.step_frame(7).expect("frame 7");
    assert_eq!(orch.active_stack(), vec![sid("Playing")]);
    assert_eq!(orch.active_substates(), expected_substates);
    assert_eq!(resume_plan.audits[0].entered_substates, expected_substates);
}

#[test]
fn same_frame_arbitration_dedup_and_invalid_substate_activation_are_enforced() {
    let mut orch = build_demo_orchestrator(TransitionArbitrationPolicy::PriorityThenOrder, 8);
    orch.request_replace(sid("MainMenu"), 0, "boot")
        .expect("boot");
    let _ = orch.step_frame(1).expect("frame 1");

    orch.request_enter_substate(sid("BossEncounter"), 0, "invalid_parent")
        .expect("enqueue invalid parent");
    let parent_err = orch.step_frame(2).expect_err("parent inactive");
    assert_eq!(
        parent_err,
        StateScheduleError::ParentStateNotActive {
            state: sid("BossEncounter"),
            parent: sid("WorldSim"),
        }
    );
    orch.queue_mut().clear();

    let s1 = orch
        .request_replace(sid("MainMenu"), 100, "redundant_menu")
        .expect("redundant");
    let s2 = orch
        .request_replace(sid("Playing"), 20, "priority_first")
        .expect("first tie");
    let s3 = orch
        .request_replace(sid("GameOver"), 20, "priority_second")
        .expect("second tie");
    let s4 = orch
        .request_replace(sid("Boot"), 5, "low_prio")
        .expect("low prio");

    let plan = orch.step_frame(3).expect("arbitrated");
    assert_eq!(orch.current_state(), Some(&sid("Playing")));
    assert_eq!(plan.deduplicated_requests, 1);
    assert_eq!(plan.audits.len(), 1);
    assert_eq!(plan.audits[0].sequence, s2);
    assert_eq!(plan.audits[0].superseded_sequences, vec![s3, s4]);
    assert!(s1 < s2);
}

#[test]
fn chained_transitions_succeed_within_limit_and_block_cycles_or_overflow() {
    let mut orch = build_demo_orchestrator(TransitionArbitrationPolicy::LastWins, 3);
    orch.bind_system(StateLifecyclePhase::OnEnter(sid("Boot")), "boot_init")
        .expect("bind");
    orch.bind_system(StateLifecyclePhase::OnExit(sid("Boot")), "boot_cleanup")
        .expect("bind");
    orch.bind_system(
        StateLifecyclePhase::OnTransition {
            from: sid("Boot"),
            to: sid("MainMenu"),
        },
        "boot_to_menu",
    )
    .expect("bind");
    orch.bind_system(StateLifecyclePhase::OnEnter(sid("MainMenu")), "menu_enter")
        .expect("bind");
    orch.bind_system(
        StateLifecyclePhase::OnUpdate(sid("MainMenu")),
        "menu_update",
    )
    .expect("bind");

    orch.request_replace(sid("Boot"), 0, "startup")
        .expect("startup");
    let chained = orch
        .step_frame_with_on_enter_hook(1, |entered, queue| {
            if entered.as_str() == "Boot" {
                queue.enqueue(
                    StateTransitionOp::Replace(sid("MainMenu")),
                    0,
                    "auto_advance",
                );
            }
        })
        .expect("valid chain");
    assert_eq!(orch.current_state(), Some(&sid("MainMenu")));
    assert_eq!(chained.audits.len(), 2);
    assert_eq!(chained.audits[0].chain_depth, 1);
    assert_eq!(chained.audits[1].chain_depth, 2);
    assert_eq!(
        chained.ordered_system_names(),
        vec![
            "boot_init",
            "boot_cleanup",
            "boot_to_menu",
            "menu_enter",
            "menu_update",
        ]
    );

    orch.request_replace(sid("Playing"), 0, "start")
        .expect("start");
    let before_cycle = orch.state_hash();
    let cycle_err = orch
        .step_frame_with_on_enter_hook(2, |entered, queue| {
            if entered.as_str() == "Playing" {
                queue.enqueue(StateTransitionOp::Replace(sid("GameOver")), 0, "hook");
            } else if entered.as_str() == "GameOver" {
                queue.enqueue(StateTransitionOp::Replace(sid("Playing")), 0, "hook");
            }
        })
        .expect_err("must detect cycle");
    assert!(matches!(
        cycle_err,
        StateScheduleError::TransitionCycleDetected { .. }
    ));
    assert_eq!(orch.state_hash(), before_cycle);
    orch.queue_mut().clear();

    orch.set_max_chain_depth(2).expect("set max depth 2");
    orch.request_replace(sid("Playing"), 0, "depth_test")
        .expect("depth_test");
    let depth_err = orch
        .step_frame_with_on_enter_hook(3, |entered, queue| {
            if entered.as_str() == "Playing" {
                queue.enqueue(StateTransitionOp::Replace(sid("PauseOverlay")), 0, "hook");
            } else if entered.as_str() == "PauseOverlay" {
                queue.enqueue(StateTransitionOp::Replace(sid("GameOver")), 0, "hook");
            }
        })
        .expect_err("must enforce max depth");
    assert!(matches!(
        depth_err,
        StateScheduleError::MaxChainDepthExceeded { max_depth: 2, .. }
    ));
}

#[test]
fn dual_run_blake3_state_and_plan_hashes_are_bit_identical_and_reset_is_clean() {
    fn run_script(orch: &mut StateScheduleOrchestrator) -> (Vec<[u8; 32]>, [u8; 32]) {
        let mut plan_hashes = Vec::new();
        orch.request_replace(sid("MainMenu"), 0, "boot")
            .expect("boot");
        plan_hashes.push(orch.step_frame(1).expect("f1").plan_hash());

        orch.request_replace(sid("Playing"), 1, "start")
            .expect("start");
        plan_hashes.push(orch.step_frame(2).expect("f2").plan_hash());

        orch.request_enter_substate(sid("BossEncounter"), 0, "boss")
            .expect("boss");
        plan_hashes.push(orch.step_frame(3).expect("f3").plan_hash());

        orch.request_push(sid("PauseOverlay"), 0, "pause")
            .expect("pause");
        plan_hashes.push(orch.step_frame(4).expect("f4").plan_hash());

        orch.request_pop(0, "resume").expect("resume");
        plan_hashes.push(orch.step_frame(5).expect("f5").plan_hash());

        (plan_hashes, orch.state_hash())
    }

    let mut run_a = build_demo_orchestrator(TransitionArbitrationPolicy::PriorityThenOrder, 8);
    let mut run_b = build_demo_orchestrator(TransitionArbitrationPolicy::PriorityThenOrder, 8);
    let (plans_a, final_a) = run_script(&mut run_a);
    let (plans_b, final_b) = run_script(&mut run_b);
    assert_eq!(plans_a, plans_b);
    assert_eq!(final_a, final_b);
    assert_ne!(plans_a[0], final_a);
    assert_eq!(
        sid("Playing").deterministic_digest(),
        sid("Playing").deterministic_digest()
    );

    run_a.reset();
    let (plans_reset, final_reset) = run_script(&mut run_a);
    assert_eq!(plans_reset, plans_b);
    assert_eq!(final_reset, final_b);
}

#[test]
fn pie_participant_dynamic_dispatch_restores_zero_residue_snapshot() {
    let mut orch = build_demo_orchestrator(TransitionArbitrationPolicy::LastWins, 8);
    orch.bind_system(StateLifecyclePhase::OnUpdate(sid("MainMenu")), "menu_tick")
        .expect("bind");
    orch.request_replace(sid("MainMenu"), 0, "editor_default")
        .expect("init");
    let _ = orch.step_frame(1).expect("frame 1");

    let baseline_hash = orch.state_hash();
    {
        let participant: &mut dyn PieParticipant = &mut orch;
        assert_eq!(
            participant.participant_name(),
            "state_schedule_orchestrator"
        );
        participant.capture_pie_snapshot();
    }

    orch.request_push(sid("Playing"), 0, "enter_pie")
        .expect("push Playing");
    let _ = orch.step_frame(2).expect("frame 2");
    orch.request_enter_substate(sid("BossEncounter"), 0, "pie_boss")
        .expect("boss");
    let _ = orch.step_frame(3).expect("frame 3");
    orch.request_replace(sid("GameOver"), 5, "pending_in_pie")
        .expect("pending");
    assert_ne!(orch.state_hash(), baseline_hash);

    {
        let participant: &mut dyn PieParticipant = &mut orch;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    assert_eq!(orch.state_hash(), baseline_hash);
    assert_eq!(orch.active_stack(), vec![sid("MainMenu")]);
    assert!(orch.active_substates().is_empty());
    assert!(orch.queue().is_empty());
    assert_eq!(orch.audit_history().len(), 1);
}
