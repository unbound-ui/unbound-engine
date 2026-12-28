use std::collections::BTreeMap;

use unbound_engine_core::{PieParticipant, Vec2};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DIGITAL_GESTURE_ARBITRATION_ORDER, DigitalState,
    FlickDirection, FlickDirectionFilter, GestureCancelReason, GestureError, GestureId,
    GestureKind, GesturePhase, GestureRecognizer, GestureRule, GestureSpec, InputSourceKind,
    MAX_WINDOW_SCALE_PERMILLE, MIN_WINDOW_SCALE_PERMILLE, PlayerSlot, hash_event_batch,
    scale_window_ticks,
};

fn slot(idx: u8) -> PlayerSlot {
    PlayerSlot::new(idx).expect("valid player slot")
}

fn digital_snap(tick: u64, entries: &[(ActionId, bool, bool, bool)]) -> ActionSnapshot {
    let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
    for &(action, pressed, just_pressed, just_released) in entries {
        snap.set(
            action,
            ActionValue::Digital(DigitalState {
                pressed,
                just_pressed,
                just_released,
            }),
        );
    }
    snap
}

fn axis_snap(tick: u64, axis: ActionId, raw: Vec2) -> ActionSnapshot {
    let mut snap = ActionSnapshot::new(tick, InputSourceKind::Gamepad);
    // Insert directly so NaN/Inf tests exercise raw non-finite values without pre-sanitization.
    snap.actions.insert(axis, ActionValue::Axis2D(raw));
    snap
}

#[test]
fn arbitration_priority_ssot_is_chord_hold_double_tap_tap() {
    assert_eq!(
        DIGITAL_GESTURE_ARBITRATION_ORDER,
        [
            GestureKind::Chord,
            GestureKind::Hold,
            GestureKind::DoubleTap,
            GestureKind::Tap,
        ]
    );
    assert!(
        GestureKind::Chord.arbitration_priority() > GestureKind::Hold.arbitration_priority()
            && GestureKind::Hold.arbitration_priority()
                > GestureKind::DoubleTap.arbitration_priority()
            && GestureKind::DoubleTap.arbitration_priority()
                > GestureKind::Tap.arbitration_priority()
    );
}

#[test]
fn same_key_hold_consumes_tap_and_double_tap_without_misfire() {
    let attack = ActionId::from_name("attack");
    let g_tap = GestureId::from_name("light_attack");
    let g_double = GestureId::from_name("combo_dash");
    let g_hold = GestureId::from_name("heavy_charge");

    let mut rec = GestureRecognizer::new();
    rec.register_rule(GestureRule::new(
        g_tap,
        GestureSpec::tap_with_max_ticks(attack, 10),
    ))
    .expect("tap rule");
    rec.register_rule(GestureRule::new(
        g_double,
        GestureSpec::double_tap(attack, 10, 14),
    ))
    .expect("double tap rule");
    rec.register_rule(GestureRule::new(g_hold, GestureSpec::hold(attack, 16)))
        .expect("hold rule");

    let mut triggered = Vec::new();
    let mut hold_ongoing = 0u32;
    let mut hold_completed = false;

    for tick in 0..=22u64 {
        let snap = match tick {
            0 => digital_snap(tick, &[(attack, true, true, false)]),
            1..=19 => digital_snap(tick, &[(attack, true, false, false)]),
            20 => digital_snap(tick, &[(attack, false, false, true)]),
            _ => digital_snap(tick, &[(attack, false, false, false)]),
        };
        let events = rec.step(tick, &snap).expect("step ok");
        for ev in events {
            match ev.phase {
                GesturePhase::Triggered => triggered.push(ev.gesture_id),
                GesturePhase::Ongoing if ev.gesture_id == g_hold => hold_ongoing += 1,
                GesturePhase::Completed if ev.gesture_id == g_hold => hold_completed = true,
                _ => {}
            }
        }
    }

    assert_eq!(triggered, vec![g_hold]);
    assert_eq!(hold_ongoing, 3); // ticks 17, 18, 19
    assert!(hold_completed);
}

#[test]
fn same_key_double_tap_defers_and_cancels_single_tap_while_single_tap_resolves_after_window() {
    let dodge = ActionId::from_name("dodge");
    let g_tap = GestureId::from_name("tap_step");
    let g_double = GestureId::from_name("double_roll");

    let mut rec = GestureRecognizer::new();
    rec.register_rule(GestureRule::new(
        g_tap,
        GestureSpec::tap_with_max_ticks(dodge, 8),
    ))
    .expect("tap");
    rec.register_rule(GestureRule::new(
        g_double,
        GestureSpec::double_tap(dodge, 8, 10),
    ))
    .expect("double tap");

    // Sequence 1: DoubleTap (press 0..2, press 6..8) -> ONLY DoubleTap triggers, Tap never fires.
    let mut triggered_seq1 = Vec::new();
    let mut tap_canceled_by_higher = false;
    for tick in 0..=25u64 {
        let snap = match tick {
            0 => digital_snap(tick, &[(dodge, true, true, false)]),
            1 => digital_snap(tick, &[(dodge, true, false, false)]),
            2 => digital_snap(tick, &[(dodge, false, false, true)]),
            6 => digital_snap(tick, &[(dodge, true, true, false)]),
            7 => digital_snap(tick, &[(dodge, true, false, false)]),
            8 => digital_snap(tick, &[(dodge, false, false, true)]),
            _ => digital_snap(tick, &[(dodge, false, false, false)]),
        };
        for ev in rec.step(tick, &snap).expect("step") {
            if ev.phase == GesturePhase::Triggered {
                triggered_seq1.push(ev.gesture_id);
            }
            if ev.gesture_id == g_tap
                && ev.phase == GesturePhase::Canceled
                && ev.cancel_reason == Some(GestureCancelReason::ConsumedByHigherPriority)
            {
                tap_canceled_by_higher = true;
            }
        }
    }
    assert_eq!(triggered_seq1, vec![g_double]);
    assert!(tap_canceled_by_higher);

    // Sequence 2: Single tap (press 30..32, no second press) -> Tap resolves right after gap expires at tick 43.
    let mut tap_trigger_tick = None;
    let mut double_triggered = false;
    for tick in 30..=50u64 {
        let snap = match tick {
            30 => digital_snap(tick, &[(dodge, true, true, false)]),
            31 => digital_snap(tick, &[(dodge, true, false, false)]),
            32 => digital_snap(tick, &[(dodge, false, false, true)]),
            _ => digital_snap(tick, &[(dodge, false, false, false)]),
        };
        for ev in rec.step(tick, &snap).expect("step") {
            if ev.phase == GesturePhase::Triggered {
                if ev.gesture_id == g_tap {
                    tap_trigger_tick = Some(ev.tick);
                } else if ev.gesture_id == g_double {
                    double_triggered = true;
                }
            }
        }
    }
    assert!(!double_triggered);
    assert_eq!(tap_trigger_tick, Some(43));
}

#[test]
fn chord_preempts_hold_double_tap_and_tap_on_shared_keys() {
    let a = ActionId::from_name("btn_a");
    let b = ActionId::from_name("btn_b");
    let g_chord = GestureId::from_name("ultimate_chord");
    let g_hold = GestureId::from_name("hold_a");
    let g_tap = GestureId::from_name("tap_a");

    let mut rec = GestureRecognizer::new();
    rec.register_rule(GestureRule::new(
        g_tap,
        GestureSpec::tap_with_max_ticks(a, 10),
    ))
    .expect("tap");
    rec.register_rule(GestureRule::new(g_hold, GestureSpec::hold(a, 12)))
        .expect("hold");
    rec.register_rule(GestureRule::new(g_chord, GestureSpec::chord([a, b], 5)))
        .expect("chord");

    let mut triggered = Vec::new();
    let mut canceled_hold = false;
    let mut canceled_tap = false;

    for tick in 0..=20u64 {
        let snap = match tick {
            0 => digital_snap(tick, &[(a, true, true, false)]),
            1..=2 => digital_snap(tick, &[(a, true, false, false)]),
            3 => digital_snap(tick, &[(a, true, false, false), (b, true, true, false)]),
            4..=16 => digital_snap(tick, &[(a, true, false, false), (b, true, false, false)]),
            17 => digital_snap(tick, &[(a, false, false, true), (b, false, false, true)]),
            _ => digital_snap(tick, &[]),
        };
        for ev in rec.step(tick, &snap).expect("step") {
            if ev.phase == GesturePhase::Triggered {
                triggered.push(ev.gesture_id);
            }
            if ev.phase == GesturePhase::Canceled
                && ev.cancel_reason == Some(GestureCancelReason::ConsumedByHigherPriority)
            {
                if ev.gesture_id == g_hold {
                    canceled_hold = true;
                }
                if ev.gesture_id == g_tap {
                    canceled_tap = true;
                }
            }
        }
    }

    assert_eq!(triggered, vec![g_chord]);
    assert!(canceled_hold);
    assert!(canceled_tap);
}

#[test]
fn directional_flick_respects_speed_threshold_deadzone_cooldown_and_nan_inf_defense() {
    let stick = ActionId::from_name("left_stick");
    let g_flick = GestureId::from_name("quick_flick");

    let mut rec = GestureRecognizer::new();
    rec.register_rule(GestureRule::new(
        g_flick,
        GestureSpec::DirectionalFlick {
            axis_action: stick,
            window_ticks: 4,
            deadzone: 0.2,
            min_magnitude: 0.8,
            min_speed_per_tick: 0.35,
            cooldown_ticks: 6,
            direction: FlickDirectionFilter::Any,
        },
    ))
    .expect("flick rule");

    // 1. Slow push below min_speed_per_tick -> must NOT trigger.
    let slow_samples = [
        Vec2::new(0.0, 0.0),
        Vec2::new(0.15, 0.0), // inside deadzone
        Vec2::new(0.35, 0.0), // speed 0.20
        Vec2::new(0.55, 0.0), // speed 0.20
        Vec2::new(0.75, 0.0), // speed 0.20
        Vec2::new(0.95, 0.0), // speed 0.20 (< 0.35)
        Vec2::new(0.0, 0.0),  // return to neutral
    ];
    for (t, &v) in slow_samples.iter().enumerate() {
        let evs = rec
            .step(t as u64, &axis_snap(t as u64, stick, v))
            .expect("step");
        assert!(
            !evs.iter().any(|e| e.phase == GesturePhase::Triggered),
            "slow push should not trigger flick at tick {t}"
        );
    }

    // 2. NaN / Inf injection -> zero panic, zero false trigger.
    let bad_samples = [
        Vec2::new(f32::NAN, 0.0),
        Vec2::new(f32::INFINITY, f32::NEG_INFINITY),
        Vec2::new(0.0, 0.0),
    ];
    for (i, &v) in bad_samples.iter().enumerate() {
        let tick = 10 + i as u64;
        let evs = rec.step(tick, &axis_snap(tick, stick, v)).expect("step");
        assert!(!evs.iter().any(|e| e.phase == GesturePhase::Triggered));
    }

    // 3. Fast flick to UpRight (0.0 -> 0.45,0.45 -> 0.7,0.7) -> triggers once, does not retrigger while held.
    let mut flick_events = Vec::new();
    let fast_samples = [
        (20u64, Vec2::new(0.0, 0.0)),
        (21, Vec2::new(0.45, 0.45)),
        (22, Vec2::new(0.70, 0.70)),
        (23, Vec2::new(0.70, 0.70)), // held
        (24, Vec2::new(0.70, 0.70)), // held
    ];
    for &(tick, v) in &fast_samples {
        let evs = rec.step(tick, &axis_snap(tick, stick, v)).expect("step");
        for ev in evs {
            if ev.phase == GesturePhase::Triggered {
                flick_events.push(*ev);
            }
        }
    }
    assert_eq!(flick_events.len(), 1);
    assert_eq!(
        flick_events[0].flick_direction,
        Some(FlickDirection::UpRight)
    );
    assert!(flick_events[0].peak_speed >= 0.35);
}

#[test]
fn accessibility_window_scale_permille_relaxes_timing_windows() {
    let jump = ActionId::from_name("jump");
    let g_tap = GestureId::from_name("tap_jump");

    let mut rec = GestureRecognizer::new();
    rec.register_rule(GestureRule::new(
        g_tap,
        GestureSpec::tap_with_max_ticks(jump, 10),
    ))
    .expect("tap");

    // Reject out-of-range permille scales cleanly.
    assert!(matches!(
        rec.set_window_scale_permille(0),
        Err(GestureError::InvalidWindowScalePermille { .. })
    ));
    assert!(matches!(
        rec.set_window_scale_permille(MIN_WINDOW_SCALE_PERMILLE - 1),
        Err(GestureError::InvalidWindowScalePermille { .. })
    ));
    assert!(matches!(
        rec.set_window_scale_permille(MAX_WINDOW_SCALE_PERMILLE + 1),
        Err(GestureError::InvalidWindowScalePermille { .. })
    ));

    // At 1.0x (1000 permille), a 14-tick press expires (> 10).
    let mut triggered_1x = false;
    for tick in 0..=14u64 {
        let snap = match tick {
            0 => digital_snap(tick, &[(jump, true, true, false)]),
            1..=13 => digital_snap(tick, &[(jump, true, false, false)]),
            _ => digital_snap(tick, &[(jump, false, false, true)]),
        };
        if rec
            .step(tick, &snap)
            .expect("step")
            .iter()
            .any(|e| e.phase == GesturePhase::Triggered)
        {
            triggered_1x = true;
        }
    }
    assert!(!triggered_1x);

    // Relax window to 1500 permille (1.5x -> 15 ticks): 14-tick press now succeeds!
    assert_eq!(scale_window_ticks(10, 1500), 15);
    rec.set_window_scale_permille(1500).expect("1.5x scale");
    let mut triggered_15x = false;
    for tick in 20..=34u64 {
        let snap = match tick {
            20 => digital_snap(tick, &[(jump, true, true, false)]),
            21..=33 => digital_snap(tick, &[(jump, true, false, false)]),
            _ => digital_snap(tick, &[(jump, false, false, true)]),
        };
        if rec
            .step(tick, &snap)
            .expect("step")
            .iter()
            .any(|e| e.phase == GesturePhase::Triggered)
        {
            triggered_15x = true;
        }
    }
    assert!(triggered_15x);
}

#[test]
fn per_player_slot_isolation_and_disconnect_auto_cancel() {
    let act = ActionId::from_name("charge_skill");
    let g_hold = GestureId::from_name("hold_skill");

    let mut rec = GestureRecognizer::new();
    rec.register_rule(GestureRule::new(g_hold, GestureSpec::hold(act, 10)))
        .expect("hold");

    let p1 = slot(1);
    let p2 = slot(2);

    // Both P1 and P2 start holding at tick 0.
    for tick in 0..=4u64 {
        let mut snaps = BTreeMap::new();
        snaps.insert(p1, digital_snap(tick, &[(act, true, tick == 0, false)]));
        snaps.insert(p2, digital_snap(tick, &[(act, true, tick == 0, false)]));
        rec.step_slots(tick, &snaps).expect("step slots");
    }

    assert!(rec.has_pending_state(p1));
    assert!(rec.has_pending_state(p2));

    // P1 disconnects at tick 5 -> P1's in-flight Hold is auto-canceled, P2 is unaffected.
    let canceled = rec.on_slot_disconnected(p1, 5);
    assert_eq!(canceled.len(), 1);
    assert_eq!(canceled[0].slot, p1);
    assert_eq!(canceled[0].phase, GesturePhase::Canceled);
    assert_eq!(
        canceled[0].cancel_reason,
        Some(GestureCancelReason::SlotDisconnected)
    );
    assert!(!rec.has_pending_state(p1));
    assert!(rec.has_pending_state(p2));

    // P2 continues holding and triggers at tick 10.
    let mut p2_triggered = false;
    for tick in 5..=10u64 {
        let evs = rec
            .step_slot(p2, tick, &digital_snap(tick, &[(act, true, false, false)]))
            .expect("p2 step");
        if evs
            .iter()
            .any(|e| e.slot == p2 && e.phase == GesturePhase::Triggered)
        {
            p2_triggered = true;
        }
    }
    assert!(p2_triggered);
}

#[test]
fn blake3_determinism_out_of_order_registration_and_dual_run_500_ticks() {
    let a = ActionId::from_name("act_a");
    let b = ActionId::from_name("act_b");
    let stick = ActionId::from_name("stick_2d");

    let rules_in_order = vec![
        GestureRule::new(
            GestureId::from_name("tap_a"),
            GestureSpec::tap_with_max_ticks(a, 6),
        ),
        GestureRule::new(GestureId::from_name("hold_a"), GestureSpec::hold(a, 14)),
        GestureRule::new(
            GestureId::from_name("dtap_a"),
            GestureSpec::double_tap(a, 6, 10),
        ),
        GestureRule::new(
            GestureId::from_name("chord_ab"),
            GestureSpec::chord([a, b], 4),
        ),
        GestureRule::new(
            GestureId::from_name("flick_stick"),
            GestureSpec::directional_flick(stick),
        ),
    ];

    let mut rec_a = GestureRecognizer::new();
    for rule in &rules_in_order {
        rec_a.register_rule(rule.clone()).expect("register a");
    }

    let mut rec_b = GestureRecognizer::new();
    for rule in rules_in_order.iter().rev() {
        rec_b.register_rule(rule.clone()).expect("register b");
    }

    assert_eq!(
        rec_a.state_hash(),
        rec_b.state_hash(),
        "out-of-order registration must yield identical initial BLAKE3 state_hash"
    );

    let p1 = slot(1);
    let p2 = slot(2);

    for tick in 0..500u64 {
        let cycle = tick % 50;
        let a_pressed =
            (2..=4).contains(&cycle) || (8..=10).contains(&cycle) || (20..=36).contains(&cycle);
        let a_jp = cycle == 2 || cycle == 8 || cycle == 20;
        let a_jr = cycle == 5 || cycle == 11 || cycle == 37;

        let b_pressed = (21..=25).contains(&cycle);
        let b_jp = cycle == 21;
        let b_jr = cycle == 26;

        let stick_vec = match cycle {
            40 => Vec2::new(0.5, 0.0),
            41 => Vec2::new(0.9, 0.0),
            42 => Vec2::new(0.9, 0.0),
            _ => Vec2::ZERO,
        };

        let mut s1 = digital_snap(
            tick,
            &[(a, a_pressed, a_jp, a_jr), (b, b_pressed, b_jp, b_jr)],
        );
        s1.set(stick, ActionValue::Axis2D(stick_vec));

        let s2 = digital_snap(
            tick,
            &[(a, (10..=26).contains(&cycle), cycle == 10, cycle == 27)],
        );

        let mut frame = BTreeMap::new();
        frame.insert(p1, s1);
        frame.insert(p2, s2);

        let ev_a = rec_a.step_slots(tick, &frame).expect("rec_a step").to_vec();
        let ev_b = rec_b.step_slots(tick, &frame).expect("rec_b step").to_vec();

        assert_eq!(ev_a, ev_b, "events diverged at tick {tick}");
        assert_eq!(
            rec_a.batch_hash(),
            rec_b.batch_hash(),
            "batch_hash diverged at tick {tick}"
        );
        assert_eq!(rec_a.batch_hash(), hash_event_batch(&ev_a));
        assert_eq!(
            rec_a.state_hash(),
            rec_b.state_hash(),
            "state_hash diverged at tick {tick}"
        );
    }
}

#[test]
fn pie_participant_exit_leaves_zero_residual_state_timers_or_events() {
    let act = ActionId::from_name("pie_action");
    let g_tap = GestureId::from_name("pie_tap");
    let g_double = GestureId::from_name("pie_double");
    let g_hold = GestureId::from_name("pie_hold");

    let mut rec = GestureRecognizer::new();
    rec.register_rule(GestureRule::new(
        g_tap,
        GestureSpec::tap_with_max_ticks(act, 8),
    ))
    .expect("tap");
    rec.register_rule(GestureRule::new(
        g_double,
        GestureSpec::double_tap(act, 8, 15),
    ))
    .expect("double");
    rec.register_rule(GestureRule::new(g_hold, GestureSpec::hold(act, 20)))
        .expect("hold");

    let pre_pie_state_hash = rec.state_hash();
    let empty_batch_hash = rec.batch_hash();

    assert_eq!(rec.participant_name(), "gesture_recognizer");
    rec.capture_pie_snapshot();

    // Simulate active PIE session:
    // - P1 completes tap 1 (so DoubleTap is waiting for second tap & Tap is deferred)
    // - P2 is mid-way through charging Hold (10/20 ticks)
    let p1 = slot(1);
    let p2 = slot(2);
    for tick in 0..=10u64 {
        let mut snaps = BTreeMap::new();
        let p1_snap = match tick {
            0 => digital_snap(tick, &[(act, true, true, false)]),
            1 => digital_snap(tick, &[(act, true, false, false)]),
            2 => digital_snap(tick, &[(act, false, false, true)]),
            _ => digital_snap(tick, &[(act, false, false, false)]),
        };
        let p2_snap = digital_snap(tick, &[(act, true, tick == 0, false)]);
        snaps.insert(p1, p1_snap);
        snaps.insert(p2, p2_snap);
        rec.step_slots(tick, &snaps).expect("pie tick");
    }

    // Mutate scale during PIE as well.
    rec.set_window_scale_permille(1500).expect("pie scale");
    assert!(rec.has_pending_state(p1));
    assert!(rec.has_pending_state(p2));
    assert!(rec.has_any_runtime_residual());
    assert_ne!(rec.state_hash(), pre_pie_state_hash);

    // Exit PIE: reset + restore snapshot -> zero residual!
    rec.reset_pie_state();
    rec.restore_pie_snapshot();

    assert!(!rec.has_pending_state(p1));
    assert!(!rec.has_pending_state(p2));
    assert!(!rec.has_any_runtime_residual());
    assert!(rec.last_batch_events().is_empty());
    assert_eq!(rec.window_scale_permille(), 1000);
    assert_eq!(rec.state_hash(), pre_pie_state_hash);
    assert_eq!(rec.batch_hash(), empty_batch_hash);
}
