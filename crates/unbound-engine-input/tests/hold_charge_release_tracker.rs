use unbound_engine_input::{
    ChargeActionId, ChargeActionSpec, ChargeEvent, ChargeSpecError, ChargeState,
    HOLD_CHARGE_RELEASE_TRACKER_HASH_DOMAIN, HoldChargeReleaseTracker, OverchargePolicy,
    PerfectWindow,
};

fn bow_spec(id: u32, policy: OverchargePolicy) -> ChargeActionSpec {
    ChargeActionSpec {
        action_id: ChargeActionId(id),
        tier_thresholds_ms: vec![200, 500, 900],
        max_hold_ms: 1000,
        overcharge_grace_ms: 300,
        overcharge_policy: policy,
        perfect_window: Some(PerfectWindow::new(850, 950)),
    }
}

#[test]
fn register_action_rejects_invalid_specs_without_panicking() {
    let mut tracker = HoldChargeReleaseTracker::new();

    let non_monotonic_equal = ChargeActionSpec {
        action_id: ChargeActionId(1),
        tier_thresholds_ms: vec![200, 200, 500],
        max_hold_ms: 1000,
        overcharge_grace_ms: 0,
        overcharge_policy: OverchargePolicy::HoldAtMax,
        perfect_window: None,
    };
    assert_eq!(
        tracker.register_action(non_monotonic_equal),
        Err(ChargeSpecError::NonMonotonicTierThresholds {
            action_id: ChargeActionId(1),
            index: 1,
            prev_ms: 200,
            curr_ms: 200,
        })
    );

    let non_monotonic_decreasing = ChargeActionSpec {
        action_id: ChargeActionId(2),
        tier_thresholds_ms: vec![300, 250],
        max_hold_ms: 1000,
        overcharge_grace_ms: 0,
        overcharge_policy: OverchargePolicy::HoldAtMax,
        perfect_window: None,
    };
    assert_eq!(
        tracker.register_action(non_monotonic_decreasing),
        Err(ChargeSpecError::NonMonotonicTierThresholds {
            action_id: ChargeActionId(2),
            index: 1,
            prev_ms: 300,
            curr_ms: 250,
        })
    );

    let threshold_exceeds_max = ChargeActionSpec {
        action_id: ChargeActionId(3),
        tier_thresholds_ms: vec![200, 1001],
        max_hold_ms: 1000,
        overcharge_grace_ms: 0,
        overcharge_policy: OverchargePolicy::HoldAtMax,
        perfect_window: None,
    };
    assert_eq!(
        tracker.register_action(threshold_exceeds_max),
        Err(ChargeSpecError::TierThresholdExceedsMaxHold {
            action_id: ChargeActionId(3),
            tier: 2,
            threshold_ms: 1001,
            max_hold_ms: 1000,
        })
    );

    let inverted_perfect = ChargeActionSpec {
        action_id: ChargeActionId(4),
        tier_thresholds_ms: vec![200],
        max_hold_ms: 1000,
        overcharge_grace_ms: 0,
        overcharge_policy: OverchargePolicy::HoldAtMax,
        perfect_window: Some(PerfectWindow::new(600, 500)),
    };
    assert_eq!(
        tracker.register_action(inverted_perfect),
        Err(ChargeSpecError::InvalidPerfectWindowRange {
            action_id: ChargeActionId(4),
            start_ms: 600,
            end_ms: 500,
        })
    );

    let perfect_exceeds_max = ChargeActionSpec {
        action_id: ChargeActionId(5),
        tier_thresholds_ms: vec![200],
        max_hold_ms: 1000,
        overcharge_grace_ms: 0,
        overcharge_policy: OverchargePolicy::HoldAtMax,
        perfect_window: Some(PerfectWindow::new(900, 1001)),
    };
    assert_eq!(
        tracker.register_action(perfect_exceeds_max),
        Err(ChargeSpecError::PerfectWindowExceedsMaxHold {
            action_id: ChargeActionId(5),
            end_ms: 1001,
            max_hold_ms: 1000,
        })
    );

    let zero_decay = ChargeActionSpec {
        action_id: ChargeActionId(6),
        tier_thresholds_ms: vec![200, 500],
        max_hold_ms: 1000,
        overcharge_grace_ms: 100,
        overcharge_policy: OverchargePolicy::DecayToTier {
            target_tier: 1,
            decay_ms: 0,
        },
        perfect_window: None,
    };
    assert_eq!(
        tracker.register_action(zero_decay),
        Err(ChargeSpecError::ZeroDecayDuration {
            action_id: ChargeActionId(6),
        })
    );

    let decay_target_too_high = ChargeActionSpec {
        action_id: ChargeActionId(7),
        tier_thresholds_ms: vec![200, 500],
        max_hold_ms: 1000,
        overcharge_grace_ms: 100,
        overcharge_policy: OverchargePolicy::DecayToTier {
            target_tier: 3,
            decay_ms: 150,
        },
        perfect_window: None,
    };
    assert_eq!(
        tracker.register_action(decay_target_too_high),
        Err(ChargeSpecError::DecayTargetTierOutOfRange {
            action_id: ChargeActionId(7),
            target_tier: 3,
            max_tier: 2,
        })
    );

    let too_many_tiers = ChargeActionSpec {
        action_id: ChargeActionId(8),
        tier_thresholds_ms: (1..=256).collect(),
        max_hold_ms: 1000,
        overcharge_grace_ms: 0,
        overcharge_policy: OverchargePolicy::HoldAtMax,
        perfect_window: None,
    };
    let err = tracker
        .register_action(too_many_tiers)
        .expect_err("256 tiers must be rejected");
    assert_eq!(
        err,
        ChargeSpecError::TooManyTiers {
            action_id: ChargeActionId(8),
            count: 256,
            max: 255,
        }
    );
    assert!(!err.to_string().is_empty());
    assert_eq!(tracker.action_count(), 0);
}

#[test]
fn duplicate_press_and_idle_release_or_cancel_return_none() {
    let mut tracker = HoldChargeReleaseTracker::new();
    let id = ChargeActionId(1);

    assert_eq!(tracker.press(id), None);
    assert_eq!(tracker.release(id), None);
    assert_eq!(tracker.cancel(id), None);
    assert_eq!(tracker.state(id), ChargeState::Idle);

    tracker
        .register_action(bow_spec(1, OverchargePolicy::HoldAtMax))
        .expect("valid spec");

    assert_eq!(tracker.release(id), None);
    assert_eq!(tracker.cancel(id), None);
    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    assert_eq!(
        tracker.state(id),
        ChargeState::Charging {
            elapsed_ms: 0,
            tier: 0
        }
    );
    assert_eq!(tracker.press(id), None);

    assert!(tracker.tick(0).is_empty());
    assert!(tracker.tick(150).is_empty());
    assert_eq!(tracker.press(id), None);

    assert_eq!(
        tracker.release(id),
        Some(ChargeEvent::Released {
            tier: 0,
            held_ms: 150,
            perfect: false,
            auto_triggered: false,
        })
    );
    assert_eq!(tracker.state(id), ChargeState::Idle);
    assert_eq!(tracker.release(id), None);
    assert_eq!(tracker.cancel(id), None);
}

#[test]
fn incremental_tier_progression_and_perfect_window_boundaries() {
    let mut tracker = HoldChargeReleaseTracker::new();
    let id = ChargeActionId(10);
    tracker
        .register_action(bow_spec(10, OverchargePolicy::HoldAtMax))
        .expect("valid spec");

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    assert_eq!(
        tracker.tick(200),
        vec![(id, ChargeEvent::TierReached { tier: 1 })]
    );
    assert_eq!(
        tracker.state(id),
        ChargeState::Charging {
            elapsed_ms: 200,
            tier: 1
        }
    );

    assert_eq!(
        tracker.tick(300),
        vec![(id, ChargeEvent::TierReached { tier: 2 })]
    );
    assert!(tracker.tick(349).is_empty());
    assert_eq!(
        tracker.release(id),
        Some(ChargeEvent::Released {
            tier: 2,
            held_ms: 849,
            perfect: false,
            auto_triggered: false,
        })
    );

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let events = tracker.tick(850);
    assert_eq!(
        events,
        vec![
            (id, ChargeEvent::TierReached { tier: 1 }),
            (id, ChargeEvent::TierReached { tier: 2 }),
        ]
    );
    assert_eq!(
        tracker.release(id),
        Some(ChargeEvent::Released {
            tier: 2,
            held_ms: 850,
            perfect: true,
            auto_triggered: false,
        })
    );

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let events = tracker.tick(950);
    assert_eq!(
        events,
        vec![
            (id, ChargeEvent::TierReached { tier: 1 }),
            (id, ChargeEvent::TierReached { tier: 2 }),
            (id, ChargeEvent::TierReached { tier: 3 }),
        ]
    );
    assert_eq!(
        tracker.release(id),
        Some(ChargeEvent::Released {
            tier: 3,
            held_ms: 950,
            perfect: true,
            auto_triggered: false,
        })
    );

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let _ = tracker.tick(951);
    assert_eq!(
        tracker.release(id),
        Some(ChargeEvent::Released {
            tier: 3,
            held_ms: 951,
            perfect: false,
            auto_triggered: false,
        })
    );
}

#[test]
fn overcharge_hold_at_max_and_cancel_interruption() {
    let mut tracker = HoldChargeReleaseTracker::new();
    let id = ChargeActionId(2);
    let mut spec = bow_spec(2, OverchargePolicy::HoldAtMax);
    spec.perfect_window = Some(PerfectWindow::new(900, 1000));
    tracker.register_action(spec).expect("valid spec");

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let events = tracker.tick(1000);
    assert_eq!(
        events,
        vec![
            (id, ChargeEvent::TierReached { tier: 1 }),
            (id, ChargeEvent::TierReached { tier: 2 }),
            (id, ChargeEvent::TierReached { tier: 3 }),
        ]
    );
    assert_eq!(
        tracker.state(id),
        ChargeState::Overcharging {
            over_ms: 0,
            tier: 3
        }
    );
    assert_eq!(
        tracker.release(id),
        Some(ChargeEvent::Released {
            tier: 3,
            held_ms: 1000,
            perfect: true,
            auto_triggered: false,
        })
    );

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let _ = tracker.tick(1450);
    assert_eq!(
        tracker.state(id),
        ChargeState::Overcharging {
            over_ms: 450,
            tier: 3
        }
    );
    assert_eq!(tracker.press(id), None);
    assert_eq!(
        tracker.cancel(id),
        Some(ChargeEvent::Canceled { held_ms: 1450 })
    );
    assert_eq!(tracker.state(id), ChargeState::Idle);
    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
}

#[test]
fn overcharge_auto_release_incremental_and_single_large_tick() {
    let mut tracker = HoldChargeReleaseTracker::new();
    let id = ChargeActionId(3);
    tracker
        .register_action(bow_spec(3, OverchargePolicy::AutoRelease))
        .expect("valid spec");

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let _ = tracker.tick(1299);
    assert_eq!(
        tracker.state(id),
        ChargeState::Overcharging {
            over_ms: 299,
            tier: 3
        }
    );
    assert_eq!(
        tracker.tick(1),
        vec![(
            id,
            ChargeEvent::Released {
                tier: 3,
                held_ms: 1300,
                perfect: false,
                auto_triggered: true,
            }
        )]
    );
    assert_eq!(tracker.state(id), ChargeState::Idle);

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let events = tracker.tick(2000);
    assert_eq!(
        events,
        vec![
            (id, ChargeEvent::TierReached { tier: 1 }),
            (id, ChargeEvent::TierReached { tier: 2 }),
            (id, ChargeEvent::TierReached { tier: 3 }),
            (
                id,
                ChargeEvent::Released {
                    tier: 3,
                    held_ms: 2000,
                    perfect: false,
                    auto_triggered: true,
                }
            ),
        ]
    );
    assert_eq!(tracker.state(id), ChargeState::Idle);
}

#[test]
fn overcharge_cancel_on_overcharge_converges_to_idle_in_same_tick() {
    let mut tracker = HoldChargeReleaseTracker::new();
    let id = ChargeActionId(4);
    tracker
        .register_action(bow_spec(4, OverchargePolicy::CancelOnOvercharge))
        .expect("valid spec");

    assert_eq!(tracker.press(id), Some(ChargeEvent::Started));
    let events = tracker.tick(1500);
    assert_eq!(
        events,
        vec![
            (id, ChargeEvent::TierReached { tier: 1 }),
            (id, ChargeEvent::TierReached { tier: 2 }),
            (id, ChargeEvent::TierReached { tier: 3 }),
            (id, ChargeEvent::Canceled { held_ms: 1500 }),
        ]
    );
    assert_eq!(tracker.state(id), ChargeState::Idle);
}

#[test]
fn overcharge_decay_to_tier_is_deterministic_and_step_size_independent() {
    let policy = OverchargePolicy::DecayToTier {
        target_tier: 1,
        decay_ms: 200,
    };

    let mut fine = HoldChargeReleaseTracker::new();
    let mut coarse = HoldChargeReleaseTracker::new();
    let id = ChargeActionId(5);
    fine.register_action(bow_spec(5, policy))
        .expect("valid spec");
    coarse
        .register_action(bow_spec(5, policy))
        .expect("valid spec");

    assert_eq!(fine.press(id), Some(ChargeEvent::Started));
    assert_eq!(coarse.press(id), Some(ChargeEvent::Started));

    let mut fine_events = Vec::new();
    for _ in 0..19 {
        fine_events.extend(fine.tick(100));
    }

    let coarse_events = coarse.tick(1900);

    let expected = vec![
        (id, ChargeEvent::TierReached { tier: 1 }),
        (id, ChargeEvent::TierReached { tier: 2 }),
        (id, ChargeEvent::TierReached { tier: 3 }),
        (id, ChargeEvent::OverchargeDecayed { new_tier: 2 }),
        (id, ChargeEvent::OverchargeDecayed { new_tier: 1 }),
    ];
    assert_eq!(fine_events, expected);
    assert_eq!(coarse_events, expected);
    assert_eq!(
        fine.state(id),
        ChargeState::Overcharging {
            over_ms: 900,
            tier: 1
        }
    );
    assert_eq!(fine.state(id), coarse.state(id));
    assert_eq!(fine.state_hash(), coarse.state_hash());

    assert!(fine.tick(1000).is_empty());
    assert_eq!(
        fine.state(id),
        ChargeState::Overcharging {
            over_ms: 1900,
            tier: 1
        }
    );
    assert_eq!(
        fine.release(id),
        Some(ChargeEvent::Released {
            tier: 1,
            held_ms: 2900,
            perfect: false,
            auto_triggered: false,
        })
    );
}

#[test]
fn saturating_arithmetic_handles_u32_max_without_overflow() {
    let mut tracker = HoldChargeReleaseTracker::new();
    let hold_id = ChargeActionId(1);
    let decay_id = ChargeActionId(2);
    let auto_id = ChargeActionId(3);

    tracker
        .register_action(ChargeActionSpec {
            action_id: hold_id,
            tier_thresholds_ms: vec![100, u32::MAX],
            max_hold_ms: u32::MAX,
            overcharge_grace_ms: u32::MAX,
            overcharge_policy: OverchargePolicy::HoldAtMax,
            perfect_window: Some(PerfectWindow::new(u32::MAX, u32::MAX)),
        })
        .expect("valid hold spec");

    tracker
        .register_action(ChargeActionSpec {
            action_id: decay_id,
            tier_thresholds_ms: vec![10, 20],
            max_hold_ms: 30,
            overcharge_grace_ms: 10,
            overcharge_policy: OverchargePolicy::DecayToTier {
                target_tier: 0,
                decay_ms: 5,
            },
            perfect_window: None,
        })
        .expect("valid decay spec");

    tracker
        .register_action(ChargeActionSpec {
            action_id: auto_id,
            tier_thresholds_ms: vec![10],
            max_hold_ms: 20,
            overcharge_grace_ms: 0,
            overcharge_policy: OverchargePolicy::AutoRelease,
            perfect_window: None,
        })
        .expect("valid auto spec");

    assert_eq!(tracker.press(hold_id), Some(ChargeEvent::Started));
    assert_eq!(tracker.press(decay_id), Some(ChargeEvent::Started));
    assert_eq!(tracker.press(auto_id), Some(ChargeEvent::Started));

    let events = tracker.tick(u32::MAX);
    assert!(events.contains(&(hold_id, ChargeEvent::TierReached { tier: 2 })));
    assert!(events.contains(&(decay_id, ChargeEvent::OverchargeDecayed { new_tier: 0 })));
    assert!(events.contains(&(
        auto_id,
        ChargeEvent::Released {
            tier: 1,
            held_ms: u32::MAX,
            perfect: false,
            auto_triggered: true,
        }
    )));
    assert_eq!(tracker.state(auto_id), ChargeState::Idle);

    assert!(tracker.tick(u32::MAX).is_empty());
    assert_eq!(
        tracker.state(hold_id),
        ChargeState::Overcharging {
            over_ms: u32::MAX,
            tier: 2
        }
    );
    assert_eq!(
        tracker.release(hold_id),
        Some(ChargeEvent::Released {
            tier: 2,
            held_ms: u32::MAX,
            perfect: false,
            auto_triggered: false,
        })
    );
}

#[test]
fn multi_action_tick_order_is_ascending_by_action_id_and_hash_is_order_independent() {
    let mut tracker_a = HoldChargeReleaseTracker::new();
    let mut tracker_b = HoldChargeReleaseTracker::new();

    for id in [30, 10, 20] {
        tracker_a
            .register_action(bow_spec(id, OverchargePolicy::HoldAtMax))
            .expect("valid spec");
    }
    for id in [10, 20, 30] {
        tracker_b
            .register_action(bow_spec(id, OverchargePolicy::HoldAtMax))
            .expect("valid spec");
    }

    assert_eq!(
        HOLD_CHARGE_RELEASE_TRACKER_HASH_DOMAIN,
        "unbound.input.hold_charge_release_tracker.v1"
    );
    assert_eq!(tracker_a.state_hash(), tracker_b.state_hash());

    for id in [30, 10, 20] {
        assert_eq!(
            tracker_a.press(ChargeActionId(id)),
            Some(ChargeEvent::Started)
        );
    }
    let events = tracker_a.tick(250);
    assert_eq!(
        events,
        vec![
            (ChargeActionId(10), ChargeEvent::TierReached { tier: 1 }),
            (ChargeActionId(20), ChargeEvent::TierReached { tier: 1 }),
            (ChargeActionId(30), ChargeEvent::TierReached { tier: 1 }),
        ]
    );
    assert_ne!(tracker_a.state_hash(), tracker_b.state_hash());
}

#[test]
fn reset_for_pie_leaves_zero_residue_matching_fresh_instance() {
    let mut baseline = HoldChargeReleaseTracker::new();
    let mut tracker = HoldChargeReleaseTracker::new();

    let spec_a = bow_spec(1, OverchargePolicy::HoldAtMax);
    let spec_b = bow_spec(
        2,
        OverchargePolicy::DecayToTier {
            target_tier: 1,
            decay_ms: 100,
        },
    );

    baseline.register_action(spec_a.clone()).expect("valid");
    baseline.register_action(spec_b.clone()).expect("valid");
    tracker.register_action(spec_a).expect("valid");
    tracker.register_action(spec_b).expect("valid");

    let initial_hash = baseline.state_hash();
    assert_eq!(tracker.state_hash(), initial_hash);

    assert_eq!(tracker.press(ChargeActionId(1)), Some(ChargeEvent::Started));
    assert_eq!(tracker.press(ChargeActionId(2)), Some(ChargeEvent::Started));
    let _ = tracker.tick(1500);
    assert_ne!(tracker.state_hash(), initial_hash);

    tracker.reset_for_pie();
    assert_eq!(tracker.state(ChargeActionId(1)), ChargeState::Idle);
    assert_eq!(tracker.state(ChargeActionId(2)), ChargeState::Idle);
    assert_eq!(tracker.state_hash(), initial_hash);
    assert_eq!(tracker.action_count(), 2);
}
