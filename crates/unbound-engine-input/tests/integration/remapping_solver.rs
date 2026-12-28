use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    ActionBinding, ActionId, ActionKind, ActionMap, BindingSource, ConflictResolutionSuggestion,
    ConflictSeverity, ContextStackArbiter, DeadzoneConfig, DigitalBinding, GamepadAxis,
    GamepadButton, InputConflictSolver, InputContext, InputContextId, InputError,
    InputRemappingSolver, InputRuntime, InputSourceKind, KeyCode, MouseButton, PhysicalInput,
    RawInputEvent, RemapConflictKind, RemapConflictPolicy, RemapRequest, ShadowReason,
};

fn build_game_action_map() -> (
    ActionMap,
    InputContextId,
    InputContextId,
    InputContextId,
    InputContextId,
) {
    let gameplay_id = InputContextId(10);
    let combat_id = InputContextId(20);
    let vehicle_id = InputContextId(30);
    let modal_id = InputContextId(40);

    let move_2d = ActionId::from_name("move_2d");
    let jump = ActionId::from_name("jump");
    let interact = ActionId::from_name("interact");
    let parry = ActionId::from_name("parry");
    let handbrake = ActionId::from_name("handbrake");
    let ui_confirm = ActionId::from_name("ui_confirm");
    let ui_cancel = ActionId::from_name("ui_cancel");

    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay.add_binding(ActionBinding {
        action: move_2d,
        kind: ActionKind::Axis2D,
        source: BindingSource::CompositeAxis2D {
            up: DigitalBinding::Key(KeyCode::KeyW),
            down: DigitalBinding::Key(KeyCode::KeyS),
            left: DigitalBinding::Key(KeyCode::KeyA),
            right: DigitalBinding::Key(KeyCode::KeyD),
        },
        deadzone: DeadzoneConfig::none(),
    });
    gameplay.add_binding(ActionBinding {
        action: move_2d,
        kind: ActionKind::Axis2D,
        source: BindingSource::GamepadStick2D {
            x_axis: GamepadAxis::LeftStickX,
            y_axis: GamepadAxis::LeftStickY,
            invert_x: false,
            invert_y: false,
        },
        deadzone: DeadzoneConfig::new(0.15, 0.95),
    });
    gameplay.add_binding(ActionBinding::key(jump, KeyCode::Space));
    gameplay.add_binding(ActionBinding::gamepad_button(jump, GamepadButton::South));
    gameplay.add_binding(ActionBinding::key(interact, KeyCode::KeyE));
    gameplay.add_binding(ActionBinding::gamepad_button(interact, GamepadButton::West));

    let mut combat = InputContext::new(combat_id, "combat", 10, false);
    combat.add_binding(ActionBinding::mouse(parry, MouseButton::Right));
    combat.add_binding(ActionBinding::key(interact, KeyCode::KeyF));

    let mut vehicle = InputContext::new(vehicle_id, "vehicle", 10, false);
    vehicle.add_binding(ActionBinding::key(handbrake, KeyCode::Space));
    vehicle.add_binding(ActionBinding::gamepad_axis(
        handbrake,
        GamepadAxis::RightTrigger,
        false,
        DeadzoneConfig::none(),
    ));

    let mut modal = InputContext::new(modal_id, "modal_menu", 100, true);
    modal.add_binding(ActionBinding::key(ui_confirm, KeyCode::Space));
    modal.add_binding(ActionBinding::key(ui_cancel, KeyCode::Escape));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    map.insert_context(combat);
    map.insert_context(vehicle);
    map.insert_context(modal);

    (map, gameplay_id, combat_id, vehicle_id, modal_id)
}

#[test]
fn wf2_input_03_multi_context_stack_priority_push_order_and_modal_blocking() {
    let (map, gameplay_id, combat_id, vehicle_id, modal_id) = build_game_action_map();
    let mut solver = InputRemappingSolver::new(map);

    assert!(solver.push_context(gameplay_id, false).is_ok());
    assert!(solver.push_context(combat_id, false).is_ok());
    assert!(solver.push_context(vehicle_id, true).is_ok());

    let arb = solver.arbitrate();
    assert_eq!(
        arb.evaluated_order,
        vec![vehicle_id, combat_id, gameplay_id]
    );
    assert_eq!(
        arb.active_contexts,
        vec![vehicle_id, combat_id, gameplay_id]
    );

    let space = PhysicalInput::Digital(DigitalBinding::Key(KeyCode::Space));
    let space_winners = arb.winners_for_input(space);
    assert_eq!(space_winners.len(), 1);
    assert_eq!(space_winners[0].context_id, vehicle_id);
    assert_eq!(space_winners[0].action, ActionId::from_name("handbrake"));

    let interact = ActionId::from_name("interact");
    let interact_winners = arb.winners_for_action(interact);
    assert_eq!(interact_winners.len(), 1);
    assert_eq!(interact_winners[0].context_id, combat_id);

    assert!(arb.shadowed_bindings.iter().any(|s| {
        s.reason == ShadowReason::ConsumedByHigherContext
            && s.shadowed.context_id == gameplay_id
            && s.shadowed.action == ActionId::from_name("jump")
    }));
    assert!(arb.shadowed_bindings.iter().any(|s| {
        s.reason == ShadowReason::ActionClaimedByHigherContext
            && s.shadowed.context_id == gameplay_id
            && s.shadowed.action == interact
    }));

    assert!(solver.push_context(modal_id, true).is_ok());
    let modal_arb = solver.arbitrate();
    assert_eq!(modal_arb.active_contexts, vec![modal_id]);
    assert!(modal_arb.is_context_blocked(vehicle_id));
    assert!(modal_arb.is_context_blocked(combat_id));
    assert!(modal_arb.is_context_blocked(gameplay_id));
    assert_eq!(modal_arb.blocking_context(gameplay_id), Some(modal_id));

    assert!(solver.set_context_enabled(modal_id, false));
    let disabled_modal_arb = solver.arbitrate();
    assert!(disabled_modal_arb.disabled_contexts.contains(&modal_id));
    assert!(!disabled_modal_arb.is_context_blocked(gameplay_id));
    assert_eq!(
        disabled_modal_arb.active_contexts,
        vec![vehicle_id, combat_id, gameplay_id]
    );

    let popped = solver.pop_context();
    assert_eq!(popped.map(|e| e.context_id), Some(modal_id));
}

#[test]
fn wf2_input_03_device_rebind_conflict_detection_policies_and_composite_overlap() {
    let (map, gameplay_id, _combat_id, vehicle_id, _modal_id) = build_game_action_map();
    let jump = ActionId::from_name("jump");
    let interact = ActionId::from_name("interact");

    let mut solver = InputRemappingSolver::new(map);
    assert!(solver.push_context(gameplay_id, false).is_ok());
    assert!(solver.push_context(vehicle_id, false).is_ok());

    let baseline_report = solver.analyze_conflicts();
    assert!(!baseline_report.has_errors());
    assert_eq!(
        baseline_report
            .diagnostics_by_kind(RemapConflictKind::CrossContextInputOverlap)
            .len(),
        1
    );
    assert_eq!(baseline_report.warning_count(), 1);

    let overlap_wasd = RemapRequest::new(
        gameplay_id,
        interact,
        ActionKind::Digital,
        0,
        BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyW)),
    );
    let sim = solver
        .simulate_rebind(overlap_wasd)
        .unwrap_or_else(|err| panic!("simulate_rebind failed: {err}"));
    assert_eq!(sim.direct_conflicts.len(), 1);
    assert_eq!(
        sim.direct_conflicts[0].existing_action,
        ActionId::from_name("move_2d")
    );
    assert!(sim.candidate_report.has_errors());
    assert!(sim.suggestions.iter().any(|s| matches!(
        s,
        ConflictResolutionSuggestion::UnbindConflicting { context_id, .. }
            if *context_id == gameplay_id
    )));

    let reject = solver.apply_rebind(overlap_wasd, RemapConflictPolicy::RejectOnConflict);
    assert!(matches!(reject, Err(InputError::BindingConflict { .. })));

    let allow_outcome = solver
        .apply_rebind(
            RemapRequest::new(
                gameplay_id,
                interact,
                ActionKind::Digital,
                0,
                BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
            ),
            RemapConflictPolicy::AllowWithWarning,
        )
        .unwrap_or_else(|err| panic!("allow_with_warning failed: {err}"));
    assert!(allow_outcome.applied);
    assert_eq!(allow_outcome.resolved_conflicts.len(), 1);
    assert!(allow_outcome.post_report.has_errors());
    assert_eq!(
        allow_outcome
            .post_report
            .diagnostics_for_device(InputSourceKind::KeyboardMouse)
            .iter()
            .filter(|d| d.severity == ConflictSeverity::Error)
            .count(),
        1
    );

    let clear_outcome = solver
        .apply_rebind(
            RemapRequest::new(
                gameplay_id,
                interact,
                ActionKind::Digital,
                1,
                BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::South)),
            ),
            RemapConflictPolicy::ClearConflicting,
        )
        .unwrap_or_else(|err| panic!("clear_conflicting failed: {err}"));
    assert_eq!(clear_outcome.resolved_conflicts.len(), 1);
    assert_eq!(clear_outcome.resolved_conflicts[0].existing_action, jump);
    assert!(
        solver
            .active()
            .bindings_for_action_on_device(gameplay_id, jump, InputSourceKind::Gamepad)
            .is_empty()
    );

    assert!(solver.restore_device_defaults(gameplay_id, InputSourceKind::Gamepad));
    assert_eq!(
        solver
            .active()
            .bindings_for_action_on_device(gameplay_id, jump, InputSourceKind::Gamepad)
            .len(),
        1
    );
}

#[test]
fn wf2_input_03_runtime_sync_and_swallowed_keys_on_pop() {
    let (map, gameplay_id, _combat_id, _vehicle_id, modal_id) = build_game_action_map();
    let jump = ActionId::from_name("jump");
    let ui_confirm = ActionId::from_name("ui_confirm");

    let mut solver = InputRemappingSolver::new(map.clone());
    assert!(solver.push_context(gameplay_id, false).is_ok());
    assert!(solver.push_context(modal_id, true).is_ok());

    let mut runtime = InputRuntime::new(map, ContextStackArbiter::new().to_input_context_stack());
    solver.apply_to_runtime(&mut runtime);

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let s0 = runtime.step_fixed_tick(0, true);
    assert!(s0.just_pressed(ui_confirm));
    assert!(!s0.is_pressed(jump));

    let popped = solver.pop_context_swallowing_bound_keys();
    assert_eq!(popped.map(|e| e.context_id), Some(modal_id));
    solver.apply_to_runtime(&mut runtime);

    let s1 = runtime.step_fixed_tick(1, true);
    assert!(!s1.is_pressed(jump));

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: false,
    });
    let _ = runtime.step_fixed_tick(2, true);

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let s3 = runtime.step_fixed_tick(3, true);
    assert!(s3.just_pressed(jump));
}

#[test]
fn wf2_input_03_deterministic_blake3_dual_run_and_pie_isolation() {
    let run_scenario = || {
        let (map, gameplay_id, combat_id, vehicle_id, modal_id) = build_game_action_map();
        let jump = ActionId::from_name("jump");
        let interact = ActionId::from_name("interact");

        let mut solver = InputRemappingSolver::new(map).with_audit_capacity(32);
        assert!(solver.push_context(gameplay_id, false).is_ok());
        assert!(solver.push_context(combat_id, false).is_ok());
        assert!(
            solver
                .apply_rebind(
                    RemapRequest::new(
                        gameplay_id,
                        jump,
                        ActionKind::Digital,
                        0,
                        BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyJ)),
                    ),
                    RemapConflictPolicy::RejectOnConflict,
                )
                .is_ok()
        );

        let pre_pie_hash = solver.state_hash();
        let pre_pie_report_hash = solver.analyze_conflicts().digest();

        solver.capture_pie_snapshot();
        assert!(solver.push_context(vehicle_id, true).is_ok());
        assert!(solver.push_context(modal_id, true).is_ok());
        assert!(
            solver
                .apply_rebind(
                    RemapRequest::new(
                        gameplay_id,
                        interact,
                        ActionKind::Digital,
                        0,
                        BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyJ)),
                    ),
                    RemapConflictPolicy::SwapSameContext,
                )
                .is_ok()
        );
        let in_pie_hash = solver.state_hash();
        assert_ne!(in_pie_hash, pre_pie_hash);

        solver.reset_pie_state();
        assert_eq!(solver.state_hash(), pre_pie_hash);

        solver.restore_pie_snapshot();
        assert_eq!(solver.state_hash(), pre_pie_hash);
        assert_eq!(solver.analyze_conflicts().digest(), pre_pie_report_hash);

        let profile = solver
            .to_remap_profile("wf2_input_03")
            .unwrap_or_else(|err| panic!("to_remap_profile failed: {err}"));
        let reloaded = InputRemappingSolver::from_remap_profile(&profile);
        assert_eq!(reloaded.active(), solver.active());

        (
            pre_pie_hash,
            in_pie_hash,
            pre_pie_report_hash,
            solver.state_hash_hex(),
            solver.audit_log().len(),
        )
    };

    let run_a = run_scenario();
    let run_b = run_scenario();
    assert_eq!(run_a, run_b);
    assert_eq!(run_a.3.len(), 64);

    let (map, _, _, _, _) = build_game_action_map();
    let all_a = InputConflictSolver::solve_all_contexts(&map);
    let all_b = InputConflictSolver::solve_all_contexts(&map);
    assert_eq!(all_a.digest(), all_b.digest());
    assert_eq!(all_a.digest_hex(), all_b.digest_hex());
}
