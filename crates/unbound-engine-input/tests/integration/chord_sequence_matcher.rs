use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    CHORD_SEQUENCE_MATCHER_HASH_DOMAIN, ChordBinding, ChordEvent, ChordId, ChordKey,
    ChordMatcherError, ChordSequenceMatcher, GamepadButton, KeyCode, MouseButton, RepeatCadence,
};

#[test]
fn sync_window_hit_boundary_timeout_and_zero_window_exact_tick() {
    let exact_id = ChordId::from_name("exact_same_tick_chord");
    let window_id = ChordId::from_name("windowed_chord");

    let mut matcher = ChordSequenceMatcher::new();
    assert_eq!(
        matcher.register_binding(ChordBinding::new(
            exact_id,
            [ChordKey::from(KeyCode::KeyQ), ChordKey::from(KeyCode::KeyE)],
            0,
        )),
        Ok(())
    );
    assert_eq!(
        matcher.register_binding(ChordBinding::new(
            window_id,
            [
                ChordKey::from(KeyCode::ControlLeft),
                ChordKey::from(KeyCode::KeyS),
            ],
            3,
        )),
        Ok(())
    );

    // Zero-window chord fails when keys are pressed 1 tick apart.
    assert!(
        matcher
            .advance_tick(10, &[ChordKey::from(KeyCode::KeyQ)], &[])
            .is_empty()
    );
    assert!(
        matcher
            .advance_tick(11, &[ChordKey::from(KeyCode::KeyE)], &[])
            .is_empty()
    );
    assert!(!matcher.is_chord_active(exact_id));

    // Release both, then press both on the exact same tick -> triggers immediately.
    assert!(
        matcher
            .advance_tick(
                12,
                &[],
                &[ChordKey::from(KeyCode::KeyQ), ChordKey::from(KeyCode::KeyE)],
            )
            .is_empty()
    );
    assert_eq!(
        matcher.advance_tick(
            13,
            &[ChordKey::from(KeyCode::KeyQ), ChordKey::from(KeyCode::KeyE)],
            &[],
        ),
        vec![ChordEvent::Triggered {
            id: exact_id,
            tick: 13,
        }]
    );
    assert!(matcher.is_chord_active(exact_id));

    // Releasing either key deactivates the chord.
    assert_eq!(
        matcher.advance_tick(14, &[], &[ChordKey::from(KeyCode::KeyE)]),
        vec![ChordEvent::Released {
            id: exact_id,
            tick: 14,
        }]
    );
    assert!(!matcher.is_chord_active(exact_id));

    // Windowed chord (window = 3): dt == 3 hits on boundary.
    assert!(
        matcher
            .advance_tick(20, &[ChordKey::from(KeyCode::ControlLeft)], &[])
            .is_empty()
    );
    assert_eq!(
        matcher.advance_tick(23, &[ChordKey::from(KeyCode::KeyS)], &[]),
        vec![ChordEvent::Triggered {
            id: window_id,
            tick: 23,
        }]
    );
    assert_eq!(
        matcher.advance_tick(
            24,
            &[],
            &[
                ChordKey::from(KeyCode::ControlLeft),
                ChordKey::from(KeyCode::KeyS),
            ],
        ),
        vec![ChordEvent::Released {
            id: window_id,
            tick: 24,
        }]
    );

    // Windowed chord (window = 3): dt == 4 misses cleanly.
    assert!(
        matcher
            .advance_tick(30, &[ChordKey::from(KeyCode::ControlLeft)], &[])
            .is_empty()
    );
    assert!(
        matcher
            .advance_tick(34, &[ChordKey::from(KeyCode::KeyS)], &[])
            .is_empty()
    );
    assert!(!matcher.is_chord_active(window_id));
}

#[test]
fn priority_arbitration_tie_break_and_sub_key_suppression() {
    let single_a = ChordId(10);
    let chord_ab_high = ChordId(20);
    let tie_first = ChordId(100);
    let tie_second = ChordId(200);
    let non_suppressing = ChordId(300);
    let sub_c = ChordId(301);

    let mut matcher = ChordSequenceMatcher::new();
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(single_a, [ChordKey::from(KeyCode::KeyA)], 0).with_priority(1),
        ),
        Ok(())
    );
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(
                chord_ab_high,
                [ChordKey::from(KeyCode::KeyA), ChordKey::from(KeyCode::KeyB)],
                3,
            )
            .with_priority(10)
            .with_suppress_sub_keys(true),
        ),
        Ok(())
    );
    // Tie-break on same priority: ascending ChordId (100 beats 200).
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(
                tie_second,
                [
                    ChordKey::from(GamepadButton::LeftBumper),
                    ChordKey::from(GamepadButton::RightBumper),
                ],
                2,
            )
            .with_priority(5)
            .with_suppress_sub_keys(true),
        ),
        Ok(())
    );
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(
                tie_first,
                [
                    ChordKey::from(GamepadButton::LeftBumper),
                    ChordKey::from(GamepadButton::RightBumper),
                ],
                2,
            )
            .with_priority(5)
            .with_suppress_sub_keys(true),
        ),
        Ok(())
    );
    // Non-suppressing high-priority chord allows overlapping lower-priority binding to coexist.
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(
                non_suppressing,
                [
                    ChordKey::from(MouseButton::Left),
                    ChordKey::from(MouseButton::Right),
                ],
                2,
            )
            .with_priority(20)
            .with_suppress_sub_keys(false),
        ),
        Ok(())
    );
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(sub_c, [ChordKey::from(MouseButton::Left)], 0).with_priority(1),
        ),
        Ok(())
    );

    // Same-tick press of A+B: high-priority chord wins and suppresses single_a.
    let ev0 = matcher.advance_tick(
        1,
        &[ChordKey::from(KeyCode::KeyA), ChordKey::from(KeyCode::KeyB)],
        &[],
    );
    assert_eq!(
        ev0,
        vec![ChordEvent::Triggered {
            id: chord_ab_high,
            tick: 1,
        }]
    );
    assert!(matcher.is_chord_active(chord_ab_high));
    assert!(!matcher.is_chord_active(single_a));
    assert!(matcher.is_key_suppressed(ChordKey::from(KeyCode::KeyA)));
    assert!(matcher.is_key_suppressed(ChordKey::from(KeyCode::KeyB)));

    // Release both.
    let _ = matcher.advance_tick(
        2,
        &[],
        &[ChordKey::from(KeyCode::KeyA), ChordKey::from(KeyCode::KeyB)],
    );

    // Staggered preemption: A activates single_a at tick 10, then B arrives at tick 12 within window.
    // chord_ab_high preempts single_a (emitting Triggered for chord_ab_high and Released for single_a).
    assert_eq!(
        matcher.advance_tick(10, &[ChordKey::from(KeyCode::KeyA)], &[]),
        vec![ChordEvent::Triggered {
            id: single_a,
            tick: 10,
        }]
    );
    assert_eq!(
        matcher.advance_tick(12, &[ChordKey::from(KeyCode::KeyB)], &[]),
        vec![
            ChordEvent::Triggered {
                id: chord_ab_high,
                tick: 12,
            },
            ChordEvent::Released {
                id: single_a,
                tick: 12,
            },
        ]
    );
    // Releasing B deactivates chord_ab_high, but single_a stays suppressed until A is released.
    assert_eq!(
        matcher.advance_tick(13, &[], &[ChordKey::from(KeyCode::KeyB)]),
        vec![ChordEvent::Released {
            id: chord_ab_high,
            tick: 13,
        }]
    );
    assert!(!matcher.is_chord_active(single_a));
    assert!(matcher.step(14).is_empty());
    // Releasing A clears suppression so a fresh press of A triggers normally.
    assert!(
        matcher
            .advance_tick(15, &[], &[ChordKey::from(KeyCode::KeyA)])
            .is_empty()
    );
    assert_eq!(
        matcher.advance_tick(16, &[ChordKey::from(KeyCode::KeyA)], &[]),
        vec![ChordEvent::Triggered {
            id: single_a,
            tick: 16,
        }]
    );

    // Same-priority tie-break: ChordId(100) wins over ChordId(200).
    let tie_events = matcher.advance_tick(
        20,
        &[
            ChordKey::from(GamepadButton::LeftBumper),
            ChordKey::from(GamepadButton::RightBumper),
        ],
        &[],
    );
    assert_eq!(
        tie_events,
        vec![ChordEvent::Triggered {
            id: tie_first,
            tick: 20,
        }]
    );
    assert!(!matcher.is_chord_active(tie_second));

    // Non-suppressing chord allows both chords to trigger in deterministic priority order.
    let coexist = matcher.advance_tick(
        30,
        &[
            ChordKey::from(MouseButton::Left),
            ChordKey::from(MouseButton::Right),
        ],
        &[],
    );
    assert_eq!(
        coexist,
        vec![
            ChordEvent::Triggered {
                id: non_suppressing,
                tick: 30,
            },
            ChordEvent::Triggered {
                id: sub_c,
                tick: 30,
            },
        ]
    );
}

#[test]
fn hold_to_repeat_integer_tick_cadence_is_exact() {
    let delayed_id = ChordId::from_name("repeat_with_delay");
    let immediate_id = ChordId::from_name("repeat_zero_initial_delay");

    let mut matcher = ChordSequenceMatcher::new();
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(
                delayed_id,
                [
                    ChordKey::from(KeyCode::ShiftLeft),
                    ChordKey::from(KeyCode::Space),
                ],
                2,
            )
            .with_repeat(RepeatCadence::new(5, 3)),
        ),
        Ok(())
    );
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(immediate_id, [ChordKey::Custom(42)], 0)
                .with_repeat(RepeatCadence::new(0, 4)),
        ),
        Ok(())
    );

    let mut observed = Vec::new();
    for tick in 10..=24 {
        let events = match tick {
            10 => matcher.advance_tick(
                tick,
                &[
                    ChordKey::from(KeyCode::ShiftLeft),
                    ChordKey::from(KeyCode::Space),
                    ChordKey::Custom(42),
                ],
                &[],
            ),
            22 => matcher.advance_tick(
                tick,
                &[],
                &[ChordKey::from(KeyCode::Space), ChordKey::Custom(42)],
            ),
            _ => matcher.step(tick),
        };
        observed.extend(events);
    }

    let delayed_events: Vec<ChordEvent> = observed
        .iter()
        .copied()
        .filter(|e| e.chord_id() == delayed_id)
        .collect();
    assert_eq!(
        delayed_events,
        vec![
            ChordEvent::Triggered {
                id: delayed_id,
                tick: 10,
            },
            ChordEvent::Repeated {
                id: delayed_id,
                tick: 15,
                repeat_count: 1,
            },
            ChordEvent::Repeated {
                id: delayed_id,
                tick: 18,
                repeat_count: 2,
            },
            ChordEvent::Repeated {
                id: delayed_id,
                tick: 21,
                repeat_count: 3,
            },
            ChordEvent::Released {
                id: delayed_id,
                tick: 22,
            },
        ]
    );

    let immediate_events: Vec<ChordEvent> = observed
        .iter()
        .copied()
        .filter(|e| e.chord_id() == immediate_id)
        .collect();
    assert_eq!(
        immediate_events,
        vec![
            ChordEvent::Triggered {
                id: immediate_id,
                tick: 10,
            },
            ChordEvent::Repeated {
                id: immediate_id,
                tick: 14,
                repeat_count: 1,
            },
            ChordEvent::Repeated {
                id: immediate_id,
                tick: 18,
                repeat_count: 2,
            },
            ChordEvent::Released {
                id: immediate_id,
                tick: 22,
            },
        ]
    );
}

#[test]
fn boundary_zero_panic_invalid_bindings_duplicate_press_tick_regression_and_u64_max_overflow() {
    let mut matcher = ChordSequenceMatcher::new();

    // Empty key set returns explicit error without panicking.
    let empty_id = ChordId(1);
    assert_eq!(
        matcher.register_binding(ChordBinding::new(empty_id, [], 2)),
        Err(ChordMatcherError::EmptyKeySet { id: empty_id })
    );

    // Zero repeat interval returns explicit error without panicking.
    let zero_repeat_id = ChordId(2);
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(zero_repeat_id, [ChordKey::from(KeyCode::KeyZ)], 0)
                .with_repeat(RepeatCadence::disabled()),
        ),
        Err(ChordMatcherError::ZeroRepeatInterval { id: zero_repeat_id })
    );

    // Valid chord for duplicate-press, regression, and u64::MAX saturation checks.
    let overflow_id = ChordId(3);
    assert_eq!(
        matcher.register_binding(
            ChordBinding::new(
                overflow_id,
                [ChordKey::from(KeyCode::KeyJ), ChordKey::from(KeyCode::KeyK)],
                2,
            )
            .with_repeat(RepeatCadence::new(2, 3)),
        ),
        Ok(())
    );

    // Releasing an unheld key is a safe no-op.
    assert!(
        matcher
            .advance_tick(5, &[], &[ChordKey::from(KeyCode::KeyJ)])
            .is_empty()
    );

    // Duplicate press of KeyJ must preserve its original press tick (10), not overwrite with 15.
    assert!(
        matcher
            .advance_tick(10, &[ChordKey::from(KeyCode::KeyJ)], &[])
            .is_empty()
    );
    assert!(
        matcher
            .advance_tick(15, &[ChordKey::from(KeyCode::KeyJ)], &[])
            .is_empty()
    );
    assert_eq!(
        matcher.key_press_tick(ChordKey::from(KeyCode::KeyJ)),
        Some(10)
    );
    // Pressing KeyK at tick 15 has spread 15 - 10 = 5 > window 2 -> does not trigger.
    assert!(
        matcher
            .advance_tick(15, &[ChordKey::from(KeyCode::KeyK)], &[])
            .is_empty()
    );
    assert!(!matcher.is_chord_active(overflow_id));

    // Tick regression (tick < last_tick) is safely clamped and never panics.
    assert!(
        matcher
            .advance_tick(
                3,
                &[],
                &[ChordKey::from(KeyCode::KeyJ), ChordKey::from(KeyCode::KeyK)],
            )
            .is_empty()
    );
    assert_eq!(matcher.last_tick(), Some(15));

    // Near u64::MAX: trigger at u64::MAX - 2, first repeat lands at u64::MAX, next repeat saturates to None.
    let near_max = u64::MAX - 2;
    assert_eq!(
        matcher.advance_tick(
            near_max,
            &[ChordKey::from(KeyCode::KeyJ), ChordKey::from(KeyCode::KeyK)],
            &[],
        ),
        vec![ChordEvent::Triggered {
            id: overflow_id,
            tick: near_max,
        }]
    );
    assert_eq!(
        matcher.step(u64::MAX),
        vec![ChordEvent::Repeated {
            id: overflow_id,
            tick: u64::MAX,
            repeat_count: 1,
        }]
    );
    // Subsequent ticks at u64::MAX must not overflow or spam repeats.
    assert!(matcher.step(u64::MAX).is_empty());
    assert_eq!(
        matcher
            .chord_state(overflow_id)
            .and_then(|s| s.next_repeat_tick),
        None
    );
}

#[test]
fn deterministic_state_hash_and_pie_participant_zero_residue_rollback() {
    assert_eq!(
        CHORD_SEQUENCE_MATCHER_HASH_DOMAIN,
        "unbound.input.chord_sequence_matcher.v1"
    );

    let binding_a = ChordBinding::new(
        ChordId::from_name("parry"),
        [
            ChordKey::from(GamepadButton::LeftBumper),
            ChordKey::from(GamepadButton::RightBumper),
        ],
        3,
    )
    .with_priority(10)
    .with_repeat(RepeatCadence::new(4, 2));

    let binding_b = ChordBinding::new(
        ChordId::from_name("guard_left"),
        [ChordKey::from(GamepadButton::LeftBumper)],
        0,
    )
    .with_priority(1)
    .with_repeat(RepeatCadence::new(3, 3));

    // Register in opposite orders on two matchers -> identical initial hash and identical replay.
    let mut matcher_a = ChordSequenceMatcher::new();
    let mut matcher_b = ChordSequenceMatcher::new();

    assert_eq!(matcher_a.register_binding(binding_a.clone()), Ok(()));
    assert_eq!(matcher_a.register_binding(binding_b.clone()), Ok(()));

    assert_eq!(matcher_b.register_binding(binding_b), Ok(()));
    assert_eq!(matcher_b.register_binding(binding_a), Ok(()));

    let pre_pie_hash = matcher_a.state_hash();
    assert_eq!(pre_pie_hash, matcher_b.state_hash());
    assert_eq!(matcher_a.participant_name(), "chord_sequence_matcher");

    // Capture PIE snapshot before entering play session.
    matcher_a.capture_pie_snapshot();

    // Run deterministic script across both matchers.
    for tick in 1..=12 {
        let (pressed, released): (&[ChordKey], &[ChordKey]) = match tick {
            1 => (&[ChordKey::from(GamepadButton::LeftBumper)], &[]),
            2 => (&[ChordKey::from(GamepadButton::RightBumper)], &[]),
            _ => (&[], &[]),
        };
        let ev_a = matcher_a.advance_tick(tick, pressed, released);
        let ev_b = matcher_b.advance_tick(tick, pressed, released);
        assert_eq!(ev_a, ev_b);
        assert_eq!(matcher_a.state_hash(), matcher_b.state_hash());
    }

    // Add a transient binding during PIE to verify snapshot restores bindings cleanly too.
    assert_eq!(
        matcher_a.register_binding(ChordBinding::new(
            ChordId::from_name("transient_pie_chord"),
            [ChordKey::from(KeyCode::F1)],
            0,
        )),
        Ok(())
    );
    assert_ne!(matcher_a.state_hash(), pre_pie_hash);
    assert!(!matcher_a.held_keys().is_empty());

    // PIE reset must wipe all held keys, active states, repeat timers, and transient bindings.
    matcher_a.reset_pie_state();
    assert!(matcher_a.held_keys().is_empty());
    assert!(matcher_a.suppressed_keys().is_empty());
    assert_eq!(matcher_a.last_tick(), None);
    assert_eq!(matcher_a.binding_count(), 2);
    assert_eq!(matcher_a.state_hash(), pre_pie_hash);

    // Simulate a panic mid-PIE and verify restore_pie_snapshot yields bit-exact zero residue.
    matcher_a.capture_pie_snapshot();
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _ = matcher_a.advance_tick(
            50,
            &[
                ChordKey::from(GamepadButton::LeftBumper),
                ChordKey::from(GamepadButton::RightBumper),
            ],
            &[],
        );
        let _ = matcher_a.step(54);
        panic!("simulated PIE crash");
    }));
    assert!(panic_res.is_err());

    <ChordSequenceMatcher as PieParticipant>::reset_pie_state(&mut matcher_a);
    matcher_a.restore_pie_snapshot();

    assert!(matcher_a.held_keys().is_empty());
    assert!(matcher_a.suppressed_keys().is_empty());
    assert_eq!(matcher_a.last_tick(), None);
    assert_eq!(matcher_a.binding_count(), 2);
    assert_eq!(matcher_a.state_hash(), pre_pie_hash);
    assert_eq!(
        <ChordSequenceMatcher as PieParticipant>::state_hash(&matcher_a),
        pre_pie_hash
    );
}
