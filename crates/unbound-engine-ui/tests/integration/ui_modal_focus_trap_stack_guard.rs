use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    EmptyTrapDeadlockPolicy, FocusRequestDecision, FocusStepDirection, FocusWidgetId,
    ModalFocusFallbackPolicy, ModalFocusTrapConfig, ModalFocusTrapError, ModalFocusTrapEvent,
    ModalFocusableWidget, ModalLayerId, ModalPreemptionPolicy, ModalPushDecision,
    ModalTrapPriority, ModalTrapRequest, UI_MODAL_FOCUS_TRAP_STACK_GUARD_PIE_PARTICIPANT_NAME,
    UiModalFocusTrapStackGuard,
};

#[test]
fn modal_focus_trap_nested_stack_interception_and_cyclic_stepping() {
    let mut guard = UiModalFocusTrapStackGuard::with_defaults();

    let _ = guard
        .set_root_widgets(
            vec![
                ModalFocusableWidget::new(FocusWidgetId(10), 10),
                ModalFocusableWidget::new(FocusWidgetId(11), 20),
            ],
            Some(FocusWidgetId(10)),
        )
        .expect("root widgets");
    assert_eq!(guard.active_focus(), Some(FocusWidgetId(10)));

    let (dec1, _) = guard
        .push_modal(
            ModalTrapRequest::new(
                ModalLayerId(1),
                ModalTrapPriority::Normal,
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(103), 30),
                    ModalFocusableWidget::new(FocusWidgetId(101), 10),
                    ModalFocusableWidget::new(FocusWidgetId(102), 10),
                    ModalFocusableWidget::new(FocusWidgetId(104), 20).with_state(true, false, true),
                    ModalFocusableWidget::new(FocusWidgetId(105), 25).with_state(false, true, true),
                ],
            )
            .with_initial_focus(FocusWidgetId(102)),
        )
        .expect("push modal 1");
    assert_eq!(
        dec1,
        ModalPushDecision::PushedTop {
            modal_id: ModalLayerId(1),
            active_focus: Some(FocusWidgetId(102)),
            preempted_modal_id: None,
        }
    );
    assert_eq!(
        guard.eligible_widgets_for_active_scope(),
        vec![FocusWidgetId(101), FocusWidgetId(102), FocusWidgetId(103)]
    );

    let (intercept_root, ev_root) = guard.request_focus(FocusWidgetId(10));
    assert_eq!(
        intercept_root,
        FocusRequestDecision::InterceptedOutOfTrap {
            requested: FocusWidgetId(10),
            active_modal_id: ModalLayerId(1),
            active_focus: Some(FocusWidgetId(102)),
        }
    );
    assert_eq!(
        ev_root,
        vec![ModalFocusTrapEvent::FocusIntercepted {
            active_modal_id: ModalLayerId(1),
            requested_widget_id: FocusWidgetId(10),
            active_focus: Some(FocusWidgetId(102)),
        }]
    );

    let (disabled_req, _) = guard.request_focus(FocusWidgetId(104));
    assert_eq!(
        disabled_req,
        FocusRequestDecision::RejectedIneligible {
            requested: FocusWidgetId(104),
            modal_id: Some(ModalLayerId(1)),
            active_focus: Some(FocusWidgetId(102)),
        }
    );

    assert_eq!(
        guard.step_focus(FocusStepDirection::Forward).0,
        FocusRequestDecision::Focused {
            widget_id: FocusWidgetId(103),
            modal_id: Some(ModalLayerId(1)),
        }
    );
    assert_eq!(
        guard.step_focus(FocusStepDirection::Forward).0,
        FocusRequestDecision::Focused {
            widget_id: FocusWidgetId(101),
            modal_id: Some(ModalLayerId(1)),
        }
    );
    assert_eq!(
        guard.step_focus(FocusStepDirection::Backward).0,
        FocusRequestDecision::Focused {
            widget_id: FocusWidgetId(103),
            modal_id: Some(ModalLayerId(1)),
        }
    );

    let _ = guard
        .set_modal_widget_state(ModalLayerId(1), FocusWidgetId(104), true, true, true)
        .expect("enable 104");
    assert_eq!(
        guard.eligible_widgets_for_modal(ModalLayerId(1)),
        Some(vec![
            FocusWidgetId(101),
            FocusWidgetId(102),
            FocusWidgetId(104),
            FocusWidgetId(103),
        ])
    );

    let (dec2, _) = guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(2),
            ModalTrapPriority::High,
            vec![
                ModalFocusableWidget::new(FocusWidgetId(201), 0),
                ModalFocusableWidget::new(FocusWidgetId(202), 1),
            ],
        ))
        .expect("push modal 2");
    assert_eq!(
        dec2,
        ModalPushDecision::PushedTop {
            modal_id: ModalLayerId(2),
            active_focus: Some(FocusWidgetId(201)),
            preempted_modal_id: None,
        }
    );

    let (intercept_lower, _) = guard.request_focus(FocusWidgetId(103));
    assert_eq!(
        intercept_lower,
        FocusRequestDecision::InterceptedOutOfTrap {
            requested: FocusWidgetId(103),
            active_modal_id: ModalLayerId(2),
            active_focus: Some(FocusWidgetId(201)),
        }
    );

    let _ = guard.pop_modal().expect("pop modal 2");
    assert_eq!(guard.active_modal_id(), Some(ModalLayerId(1)));
    assert_eq!(guard.active_focus(), Some(FocusWidgetId(103)));

    let _ = guard.pop_modal().expect("pop modal 1");
    assert!(guard.is_stack_empty());
    assert_eq!(guard.active_focus(), Some(FocusWidgetId(10)));
}

#[test]
fn non_top_modal_close_rewires_return_chain_cleanly() {
    let mut guard = UiModalFocusTrapStackGuard::with_defaults();
    let _ = guard
        .set_root_widgets(
            vec![ModalFocusableWidget::new(FocusWidgetId(1), 0)],
            Some(FocusWidgetId(1)),
        )
        .expect("root");

    let _ = guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(10),
            ModalTrapPriority::Normal,
            vec![
                ModalFocusableWidget::new(FocusWidgetId(101), 0),
                ModalFocusableWidget::new(FocusWidgetId(102), 1),
            ],
        ))
        .expect("push m1");
    let _ = guard.request_focus(FocusWidgetId(102));

    let _ = guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(20),
            ModalTrapPriority::Normal,
            vec![
                ModalFocusableWidget::new(FocusWidgetId(201), 0),
                ModalFocusableWidget::new(FocusWidgetId(202), 1),
            ],
        ))
        .expect("push m2");
    let _ = guard.request_focus(FocusWidgetId(202));

    let _ = guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(30),
            ModalTrapPriority::High,
            vec![ModalFocusableWidget::new(FocusWidgetId(301), 0)],
        ))
        .expect("push m3");

    assert_eq!(
        guard
            .get_modal(ModalLayerId(30))
            .and_then(|f| f.return_focus),
        Some(FocusWidgetId(202))
    );

    let (closed_m2, events) = guard
        .close_modal(ModalLayerId(20))
        .expect("close middle m2");
    assert_eq!(closed_m2.modal_id, ModalLayerId(20));
    assert_eq!(guard.stack_depth(), 2);
    assert_eq!(guard.active_modal_id(), Some(ModalLayerId(30)));
    assert_eq!(guard.active_focus(), Some(FocusWidgetId(301)));
    assert_eq!(
        guard
            .get_modal(ModalLayerId(30))
            .and_then(|f| f.return_focus),
        Some(FocusWidgetId(102))
    );
    assert!(events.contains(&ModalFocusTrapEvent::ReturnChainRewired {
        upper_modal_id: ModalLayerId(30),
        removed_modal_id: ModalLayerId(20),
        previous_return_focus: Some(FocusWidgetId(202)),
        new_return_focus: Some(FocusWidgetId(102)),
    }));
    assert_eq!(guard.stats().total_return_chain_rewired, 1);

    let _ = guard.pop_modal().expect("pop m3");
    assert_eq!(guard.active_modal_id(), Some(ModalLayerId(10)));
    assert_eq!(guard.active_focus(), Some(FocusWidgetId(102)));

    let _ = guard.pop_modal().expect("pop m1");
    assert!(guard.is_stack_empty());
    assert_eq!(guard.active_focus(), Some(FocusWidgetId(1)));
}

#[test]
fn invalidated_focus_applies_deterministic_fallback_policies() {
    let nearest_cfg = ModalFocusTrapConfig {
        fallback_policy: ModalFocusFallbackPolicy::NearestTabOrderInScope,
        ..ModalFocusTrapConfig::default()
    };
    let mut nearest_guard = UiModalFocusTrapStackGuard::new(nearest_cfg).expect("valid config");
    let _ = nearest_guard
        .push_modal(
            ModalTrapRequest::new(
                ModalLayerId(1),
                ModalTrapPriority::Normal,
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(10), 10),
                    ModalFocusableWidget::new(FocusWidgetId(20), 20),
                    ModalFocusableWidget::new(FocusWidgetId(30), 25),
                    ModalFocusableWidget::new(FocusWidgetId(40), 40),
                ],
            )
            .with_initial_focus(FocusWidgetId(20)),
        )
        .expect("push");

    let ev_disable = nearest_guard
        .set_modal_widget_state(ModalLayerId(1), FocusWidgetId(20), true, false, true)
        .expect("disable 20");
    assert_eq!(nearest_guard.active_focus(), Some(FocusWidgetId(30)));
    assert!(
        ev_disable.contains(&ModalFocusTrapEvent::FocusFallbackApplied {
            modal_id: Some(ModalLayerId(1)),
            invalid_widget_id: FocusWidgetId(20),
            fallback_widget_id: Some(FocusWidgetId(30)),
        })
    );

    let _ = nearest_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(2),
            ModalTrapPriority::High,
            vec![ModalFocusableWidget::new(FocusWidgetId(200), 0)],
        ))
        .expect("push top");
    let _ = nearest_guard
        .remove_modal_widget(ModalLayerId(1), FocusWidgetId(30))
        .expect("remove lower return target");

    let (_, pop_events) = nearest_guard.pop_modal().expect("pop top");
    assert_eq!(nearest_guard.active_focus(), Some(FocusWidgetId(10)));
    assert!(
        pop_events.contains(&ModalFocusTrapEvent::FocusFallbackApplied {
            modal_id: Some(ModalLayerId(1)),
            invalid_widget_id: FocusWidgetId(30),
            fallback_widget_id: Some(FocusWidgetId(10)),
        })
    );

    let safe_cfg = ModalFocusTrapConfig {
        fallback_policy: ModalFocusFallbackPolicy::SafeFallbackThenFirst,
        ..ModalFocusTrapConfig::default()
    };
    let mut safe_guard = UiModalFocusTrapStackGuard::new(safe_cfg).expect("valid config");
    safe_guard
        .set_safe_fallback_focus(Some(FocusWidgetId(99)))
        .expect("safe fallback");
    let _ = safe_guard
        .set_root_widgets(
            vec![
                ModalFocusableWidget::new(FocusWidgetId(1), 0),
                ModalFocusableWidget::new(FocusWidgetId(2), 1),
                ModalFocusableWidget::new(FocusWidgetId(99), 50),
            ],
            Some(FocusWidgetId(2)),
        )
        .expect("root");
    let _ = safe_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(5),
            ModalTrapPriority::Normal,
            vec![ModalFocusableWidget::new(FocusWidgetId(500), 0)],
        ))
        .expect("push");
    let _ = safe_guard
        .set_root_widget_state(FocusWidgetId(2), false, true, true)
        .expect("hide root return target");

    let _ = safe_guard.pop_modal().expect("pop");
    assert_eq!(safe_guard.active_focus(), Some(FocusWidgetId(99)));

    let first_cfg = ModalFocusTrapConfig {
        fallback_policy: ModalFocusFallbackPolicy::FirstEligibleInScope,
        ..ModalFocusTrapConfig::default()
    };
    let mut first_guard = UiModalFocusTrapStackGuard::new(first_cfg).expect("valid config");
    let _ = first_guard
        .push_modal(
            ModalTrapRequest::new(
                ModalLayerId(1),
                ModalTrapPriority::Normal,
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(8), 5),
                    ModalFocusableWidget::new(FocusWidgetId(9), 10),
                    ModalFocusableWidget::new(FocusWidgetId(7), 20),
                ],
            )
            .with_initial_focus(FocusWidgetId(7)),
        )
        .expect("push");
    let _ = first_guard
        .remove_modal_widget(ModalLayerId(1), FocusWidgetId(7))
        .expect("remove 7");
    assert_eq!(first_guard.active_focus(), Some(FocusWidgetId(8)));
}

#[test]
fn empty_stack_deadlock_prevention_and_priority_preemption() {
    let mut empty_guard = UiModalFocusTrapStackGuard::with_defaults();
    assert!(empty_guard.pop_modal().is_none());
    assert_eq!(
        empty_guard.close_modal(ModalLayerId(404)),
        Err(ModalFocusTrapError::ModalNotFound {
            modal_id: ModalLayerId(404),
        })
    );
    assert_eq!(
        empty_guard.step_focus(FocusStepDirection::Forward).0,
        FocusRequestDecision::NoFocusableWidget { modal_id: None }
    );
    assert!(empty_guard.recover_from_empty_trap().is_empty());
    assert!(
        empty_guard
            .preempt_lower_priority(ModalTrapPriority::Critical)
            .is_empty()
    );

    let reject_empty_cfg = ModalFocusTrapConfig {
        empty_trap_deadlock_policy: EmptyTrapDeadlockPolicy::RejectEmptyTrap,
        ..ModalFocusTrapConfig::default()
    };
    let mut reject_empty_guard =
        UiModalFocusTrapStackGuard::new(reject_empty_cfg).expect("valid config");
    assert_eq!(
        reject_empty_guard.push_modal(ModalTrapRequest::new(
            ModalLayerId(1),
            ModalTrapPriority::Normal,
            vec![ModalFocusableWidget::new(FocusWidgetId(10), 0).with_state(false, true, true)],
        )),
        Err(ModalFocusTrapError::EmptyFocusableSet {
            modal_id: ModalLayerId(1),
        })
    );

    let auto_pop_cfg = ModalFocusTrapConfig {
        empty_trap_deadlock_policy: EmptyTrapDeadlockPolicy::AutoPopOnEmptyTrap,
        ..ModalFocusTrapConfig::default()
    };
    let mut auto_pop_guard = UiModalFocusTrapStackGuard::new(auto_pop_cfg).expect("valid config");
    let _ = auto_pop_guard
        .set_root_widgets(
            vec![ModalFocusableWidget::new(FocusWidgetId(1), 0)],
            Some(FocusWidgetId(1)),
        )
        .expect("root");
    let _ = auto_pop_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(10),
            ModalTrapPriority::Normal,
            vec![ModalFocusableWidget::new(FocusWidgetId(100), 0)],
        ))
        .expect("push");
    let auto_events = auto_pop_guard
        .set_modal_widget_state(ModalLayerId(10), FocusWidgetId(100), false, false, false)
        .expect("disable last widget");
    assert!(auto_pop_guard.is_stack_empty());
    assert_eq!(auto_pop_guard.active_focus(), Some(FocusWidgetId(1)));
    assert_eq!(auto_pop_guard.stats().total_deadlock_auto_pops, 1);
    assert!(
        auto_events.contains(&ModalFocusTrapEvent::DeadlockAutoPopped {
            modal_id: ModalLayerId(10),
            restored_focus: Some(FocusWidgetId(1)),
        })
    );

    let guarded_cfg = ModalFocusTrapConfig {
        empty_trap_deadlock_policy: EmptyTrapDeadlockPolicy::AllowEmptyTrapWithGuard,
        ..ModalFocusTrapConfig::default()
    };
    let mut guarded = UiModalFocusTrapStackGuard::new(guarded_cfg).expect("valid config");
    let _ = guarded
        .set_root_widgets(
            vec![ModalFocusableWidget::new(FocusWidgetId(1), 0)],
            Some(FocusWidgetId(1)),
        )
        .expect("root");
    let _ = guarded
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(20),
            ModalTrapPriority::Normal,
            Vec::new(),
        ))
        .expect("allow empty trap");
    assert!(guarded.is_empty_trap_guard_active());
    let recover_events = guarded.recover_from_empty_trap();
    assert!(!guarded.is_empty_trap_guard_active());
    assert!(guarded.is_stack_empty());
    assert_eq!(guarded.active_focus(), Some(FocusWidgetId(1)));
    assert!(
        recover_events.contains(&ModalFocusTrapEvent::DeadlockAutoPopped {
            modal_id: ModalLayerId(20),
            restored_focus: Some(FocusWidgetId(1)),
        })
    );

    let strict_cfg = ModalFocusTrapConfig {
        max_stack_depth: 2,
        preemption_policy: ModalPreemptionPolicy::StrictTopPriority,
        ..ModalFocusTrapConfig::default()
    };
    let mut strict_guard = UiModalFocusTrapStackGuard::new(strict_cfg).expect("valid config");
    let _ = strict_guard
        .push_modal(
            ModalTrapRequest::new(
                ModalLayerId(1),
                ModalTrapPriority::Low,
                vec![ModalFocusableWidget::new(FocusWidgetId(11), 0)],
            )
            .with_allow_preemption(false),
        )
        .expect("push protected low");
    let _ = strict_guard.tick();
    let _ = strict_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(2),
            ModalTrapPriority::High,
            vec![ModalFocusableWidget::new(FocusWidgetId(22), 0)],
        ))
        .expect("push high");

    let (rejected_low, _) = strict_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(3),
            ModalTrapPriority::Normal,
            vec![ModalFocusableWidget::new(FocusWidgetId(33), 0)],
        ))
        .expect("reject lower than top");
    assert_eq!(
        rejected_low,
        ModalPushDecision::RejectedByHigherPriority {
            modal_id: ModalLayerId(3),
            top_modal_id: ModalLayerId(2),
            top_priority: ModalTrapPriority::High,
        }
    );

    let (preempt_dec, preempt_ev) = strict_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(4),
            ModalTrapPriority::Critical,
            vec![ModalFocusableWidget::new(FocusWidgetId(44), 0)],
        ))
        .expect("critical preempts preemptible high rather than protected low");
    assert_eq!(
        preempt_dec,
        ModalPushDecision::PushedTop {
            modal_id: ModalLayerId(4),
            active_focus: Some(FocusWidgetId(44)),
            preempted_modal_id: Some(ModalLayerId(2)),
        }
    );
    assert!(preempt_ev.contains(&ModalFocusTrapEvent::ModalPreempted {
        evicted_modal_id: ModalLayerId(2),
        evicted_priority: ModalTrapPriority::High,
        by_modal_id: Some(ModalLayerId(4)),
    }));
    assert!(strict_guard.get_modal(ModalLayerId(1)).is_some());
    assert!(strict_guard.get_modal(ModalLayerId(2)).is_none());

    let insert_cfg = ModalFocusTrapConfig {
        max_stack_depth: 4,
        preemption_policy: ModalPreemptionPolicy::InsertBelowHigherPriority,
        ..ModalFocusTrapConfig::default()
    };
    let mut insert_guard = UiModalFocusTrapStackGuard::new(insert_cfg).expect("valid config");
    let _ = insert_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(100),
            ModalTrapPriority::Critical,
            vec![ModalFocusableWidget::new(FocusWidgetId(1001), 0)],
        ))
        .expect("push critical");
    let (inserted_below, _) = insert_guard
        .push_modal(ModalTrapRequest::new(
            ModalLayerId(50),
            ModalTrapPriority::Normal,
            vec![ModalFocusableWidget::new(FocusWidgetId(501), 0)],
        ))
        .expect("insert below critical");
    assert_eq!(
        inserted_below,
        ModalPushDecision::InsertedBelowHigher {
            modal_id: ModalLayerId(50),
            stack_index: 0,
            preempted_modal_id: None,
        }
    );
    assert_eq!(insert_guard.active_modal_id(), Some(ModalLayerId(100)));
    assert_eq!(insert_guard.active_focus(), Some(FocusWidgetId(1001)));

    let _ = insert_guard.pop_modal().expect("pop critical");
    assert_eq!(insert_guard.active_modal_id(), Some(ModalLayerId(50)));
    assert_eq!(insert_guard.active_focus(), Some(FocusWidgetId(501)));

    let evicted_events = insert_guard.preempt_lower_priority(ModalTrapPriority::High);
    assert_eq!(evicted_events.len(), 2);
    assert!(insert_guard.is_stack_empty());
}

#[test]
fn dual_run_determinism_and_pie_normal_and_panic_rollback() {
    let config = ModalFocusTrapConfig {
        max_stack_depth: 3,
        fallback_policy: ModalFocusFallbackPolicy::NearestTabOrderInScope,
        preemption_policy: ModalPreemptionPolicy::InsertBelowHigherPriority,
        empty_trap_deadlock_policy: EmptyTrapDeadlockPolicy::AutoPopOnEmptyTrap,
    };

    let run_scenario = || {
        let mut guard = UiModalFocusTrapStackGuard::new(config).expect("valid config");
        let mut trace = Vec::new();

        let _ = guard
            .set_root_widgets(
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(1), 0),
                    ModalFocusableWidget::new(FocusWidgetId(2), 10),
                ],
                Some(FocusWidgetId(2)),
            )
            .expect("root");
        let _ = guard.advance_ticks(3);

        let (d1, e1) = guard
            .push_modal(ModalTrapRequest::new(
                ModalLayerId(10),
                ModalTrapPriority::Low,
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(101), 10),
                    ModalFocusableWidget::new(FocusWidgetId(102), 20),
                ],
            ))
            .expect("m10");
        trace.push((format!("{d1:?}"), e1));
        let _ = guard.tick();

        let (d2, e2) = guard
            .push_modal(ModalTrapRequest::new(
                ModalLayerId(20),
                ModalTrapPriority::Normal,
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(201), 10),
                    ModalFocusableWidget::new(FocusWidgetId(202), 20),
                ],
            ))
            .expect("m20");
        trace.push((format!("{d2:?}"), e2));

        let _ = guard.step_focus(FocusStepDirection::Forward);
        let _ = guard.request_focus(FocusWidgetId(1));

        let (d3, e3) = guard
            .push_modal(ModalTrapRequest::new(
                ModalLayerId(30),
                ModalTrapPriority::High,
                vec![
                    ModalFocusableWidget::new(FocusWidgetId(301), 5),
                    ModalFocusableWidget::new(FocusWidgetId(302), 15),
                ],
            ))
            .expect("m30");
        trace.push((format!("{d3:?}"), e3));

        let (_, close_ev) = guard.close_modal(ModalLayerId(20)).expect("close middle");
        trace.push(("close_m20".to_string(), close_ev));

        let (d4, e4) = guard
            .push_modal(ModalTrapRequest::new(
                ModalLayerId(40),
                ModalTrapPriority::Critical,
                vec![ModalFocusableWidget::new(FocusWidgetId(401), 0)],
            ))
            .expect("m40");
        trace.push((format!("{d4:?}"), e4));

        (guard, trace)
    };

    let (mut run_a, trace_a) = run_scenario();
    let (run_b, trace_b) = run_scenario();

    assert_eq!(trace_a, trace_b);
    assert_eq!(run_a.state_digest(), run_b.state_digest());
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash_hex(), run_b.state_hash_hex());
    assert_eq!(
        run_a.participant_name(),
        UI_MODAL_FOCUS_TRAP_STACK_GUARD_PIE_PARTICIPANT_NAME
    );

    let fresh = UiModalFocusTrapStackGuard::new(config).expect("fresh");
    let fresh_digest = fresh.state_digest();
    let baseline_digest = run_a.state_digest();
    let baseline_depth = run_a.stack_depth();
    let baseline_focus = run_a.active_focus();
    let baseline_stats = run_a.stats();
    let baseline_tick = run_a.current_tick();

    for cycle in 0..3u32 {
        run_a.capture_pie_snapshot();
        run_a.reset_pie_state();
        assert_eq!(run_a.state_digest(), fresh_digest);
        assert!(run_a.is_stack_empty());
        assert_eq!(run_a.active_focus(), None);
        assert_eq!(run_a.current_tick(), 0);

        let pie_result = catch_unwind(AssertUnwindSafe(|| {
            let _ = run_a
                .push_modal(ModalTrapRequest::new(
                    ModalLayerId(900 + u64::from(cycle)),
                    ModalTrapPriority::Critical,
                    vec![ModalFocusableWidget::new(FocusWidgetId(9001), 0)],
                ))
                .expect("pie push");
            let _ = run_a.advance_ticks(9);
            assert_eq!(run_a.stack_depth(), 1);
            assert_ne!(run_a.state_digest(), fresh_digest);
            if cycle == 2 {
                panic!("simulated PIE panic");
            }
        }));

        if cycle == 2 {
            assert!(pie_result.is_err());
        } else {
            assert!(pie_result.is_ok());
        }

        run_a.restore_pie_snapshot();
        assert_eq!(run_a.state_digest(), baseline_digest);
        assert_eq!(PieParticipant::state_hash(&run_a), baseline_digest);
        assert_eq!(run_a.stack_depth(), baseline_depth);
        assert_eq!(run_a.active_focus(), baseline_focus);
        assert_eq!(run_a.stats(), baseline_stats);
        assert_eq!(run_a.current_tick(), baseline_tick);
    }

    run_a.reset_for_pie();
    assert_eq!(run_a.state_digest(), fresh_digest);
}
