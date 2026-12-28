use unbound_engine_core::{
    COOLDOWN_CHARGE_TRACKER_HASH_DOMAIN, CooldownChargeTracker, CooldownSlotSpec,
    CooldownTrackerError, HASTE_BPS_BASE, MAX_HASTE_BPS, MAX_TRACKED_SLOTS, PieParticipant,
    SharedGroupState, TriggerOutcome,
};

fn dash_spec() -> CooldownSlotSpec {
    CooldownSlotSpec {
        ability_id: 1,
        max_charges: 3,
        recharge_duration_us: 2_000_000,
        shared_group_id: Some(100),
        shared_lock_us: 300_000,
    }
}

fn blink_spec() -> CooldownSlotSpec {
    CooldownSlotSpec {
        ability_id: 2,
        max_charges: 2,
        recharge_duration_us: 5_000_000,
        shared_group_id: Some(100),
        shared_lock_us: 750_000,
    }
}

#[test]
fn multi_charge_trigger_and_large_step_recharge_remainder() {
    let mut tracker = CooldownChargeTracker::new();
    let spec = CooldownSlotSpec {
        ability_id: 42,
        max_charges: 4,
        recharge_duration_us: 1_000_000,
        shared_group_id: None,
        shared_lock_us: 0,
    };
    tracker.register_slot(7, spec).expect("register slot");

    for expected_remaining in (0_u16..4).rev() {
        assert_eq!(
            tracker.trigger(7, 42),
            TriggerOutcome::Consumed {
                remaining_charges: expected_remaining
            }
        );
    }

    assert_eq!(
        tracker.trigger(7, 42),
        TriggerOutcome::BlockedNoCharge {
            next_charge_in_us: 1_000_000
        }
    );

    tracker.advance(2_400_000);
    let state = tracker.slot_state(7, 42).expect("slot state");
    assert_eq!(state.current_charges, 2);
    assert_eq!(state.recharge_elapsed_us, 400_000);
    assert_eq!(tracker.next_charge_in_us(7, 42), Some(600_000));

    tracker.advance(1_600_000);
    let full = tracker.slot_state(7, 42).expect("full state");
    assert_eq!(full.current_charges, 4);
    assert_eq!(full.recharge_elapsed_us, 0);
    assert_eq!(tracker.next_charge_in_us(7, 42), Some(0));
}

#[test]
fn shared_cooldown_group_blocks_sibling_abilities_and_keeps_max_lock() {
    let mut tracker = CooldownChargeTracker::new();
    tracker.register_slot(1, dash_spec()).expect("dash");
    tracker.register_slot(1, blink_spec()).expect("blink");
    tracker.register_slot(2, dash_spec()).expect("other owner");

    assert_eq!(
        tracker.trigger(1, 2),
        TriggerOutcome::Consumed {
            remaining_charges: 1
        }
    );
    assert_eq!(
        tracker.shared_group_state(1, 100),
        Some(SharedGroupState {
            remaining_lock_us: 750_000
        })
    );

    assert_eq!(
        tracker.trigger(1, 1),
        TriggerOutcome::BlockedSharedGroup {
            group_id: 100,
            remaining_us: 750_000
        }
    );
    assert_eq!(
        tracker
            .slot_state(1, 1)
            .expect("dash untouched")
            .current_charges,
        3
    );

    assert_eq!(
        tracker.trigger(2, 1),
        TriggerOutcome::Consumed {
            remaining_charges: 2
        }
    );

    tracker.advance(300_000);
    assert_eq!(tracker.shared_group_remaining_us(1, 100), 450_000);
    assert_eq!(tracker.shared_group_remaining_us(2, 100), 0);
    assert_eq!(tracker.shared_group_state(2, 100), None);

    tracker.advance(450_000);
    assert_eq!(tracker.shared_group_remaining_us(1, 100), 0);
    assert_eq!(
        tracker.trigger(1, 1),
        TriggerOutcome::Consumed {
            remaining_charges: 2
        }
    );
    assert_eq!(tracker.shared_group_remaining_us(1, 100), 300_000);
}

#[test]
fn haste_bps_pause_and_reduce_cooldown_behave_deterministically() {
    let mut tracker = CooldownChargeTracker::new();
    let spec = CooldownSlotSpec {
        ability_id: 9,
        max_charges: 2,
        recharge_duration_us: 1_000_000,
        shared_group_id: Some(5),
        shared_lock_us: 400_000,
    };
    tracker
        .register_slot_with_charges(10, spec, 0)
        .expect("register");

    assert_eq!(
        tracker.set_haste_bps(10, 9, MAX_HASTE_BPS + 1),
        Err(CooldownTrackerError::InvalidHasteBps {
            haste_bps: MAX_HASTE_BPS + 1,
            max_haste_bps: MAX_HASTE_BPS,
        })
    );

    tracker.set_haste_bps(10, 9, 25_000).expect("2.5x haste");
    assert_eq!(tracker.next_charge_in_us(10, 9), Some(400_000));
    tracker.advance(200_000);
    let mid = tracker.slot_state(10, 9).expect("mid");
    assert_eq!(mid.current_charges, 0);
    assert_eq!(mid.recharge_elapsed_us, 500_000);
    assert_eq!(tracker.next_charge_in_us(10, 9), Some(200_000));

    tracker.set_paused(10, 9, true).expect("pause");
    assert_eq!(
        tracker.trigger(10, 9),
        TriggerOutcome::BlockedNoCharge {
            next_charge_in_us: u64::MAX
        }
    );
    tracker.advance(10_000_000);
    assert_eq!(
        tracker
            .slot_state(10, 9)
            .expect("frozen")
            .recharge_elapsed_us,
        500_000
    );

    let charges = tracker
        .reduce_cooldown_us(10, 9, 700_000)
        .expect("reduce cooldown while paused");
    assert_eq!(charges, 1);
    assert_eq!(
        tracker
            .slot_state(10, 9)
            .expect("after reduce")
            .recharge_elapsed_us,
        200_000
    );

    tracker.set_paused(10, 9, false).expect("unpause");
    tracker.set_haste_bps(10, 9, 0).expect("zero haste freeze");
    tracker.advance(5_000_000);
    assert_eq!(
        tracker.slot_state(10, 9).expect("haste 0").current_charges,
        1
    );
    assert_eq!(
        tracker
            .slot_state(10, 9)
            .expect("haste 0")
            .recharge_elapsed_us,
        200_000
    );

    tracker
        .set_haste_bps(10, 9, HASTE_BPS_BASE)
        .expect("1x haste");
    tracker.advance(800_000);
    assert_eq!(
        tracker
            .slot_state(10, 9)
            .expect("recharged")
            .current_charges,
        2
    );
    assert_eq!(
        tracker
            .slot_state(10, 9)
            .expect("recharged")
            .recharge_elapsed_us,
        0
    );
}

#[test]
fn remove_owner_clears_all_slots_and_shared_groups_for_that_owner_only() {
    let mut tracker = CooldownChargeTracker::new();
    tracker.register_slot(1, dash_spec()).expect("o1 dash");
    tracker.register_slot(1, blink_spec()).expect("o1 blink");
    tracker.register_slot(2, dash_spec()).expect("o2 dash");

    assert_eq!(
        tracker.trigger(1, 1),
        TriggerOutcome::Consumed {
            remaining_charges: 2
        }
    );
    assert_eq!(
        tracker.trigger(2, 1),
        TriggerOutcome::Consumed {
            remaining_charges: 2
        }
    );
    assert_eq!(tracker.slot_count(), 3);
    assert_eq!(tracker.shared_group_count(), 2);

    let removed = tracker.remove_owner(1);
    assert_eq!(removed, 2);
    assert_eq!(tracker.slot_count(), 1);
    assert_eq!(tracker.shared_group_count(), 1);
    assert_eq!(tracker.trigger(1, 1), TriggerOutcome::UnknownSlot);
    assert_eq!(tracker.shared_group_remaining_us(1, 100), 0);
    assert_eq!(tracker.shared_group_remaining_us(2, 100), 300_000);
}

#[test]
fn edge_cases_zero_charges_zero_duration_u64_max_and_capacity_limit() {
    let mut tracker = CooldownChargeTracker::new();
    tracker
        .register_slot(
            1,
            CooldownSlotSpec {
                ability_id: 1,
                max_charges: 0,
                recharge_duration_us: 0,
                shared_group_id: Some(1),
                shared_lock_us: 100,
            },
        )
        .expect("zero max charges");
    tracker
        .register_slot_with_charges(
            1,
            CooldownSlotSpec {
                ability_id: 2,
                max_charges: 3,
                recharge_duration_us: 0,
                shared_group_id: None,
                shared_lock_us: 0,
            },
            1,
        )
        .expect("instant recharge");

    assert_eq!(
        tracker.trigger(1, 1),
        TriggerOutcome::BlockedNoCharge {
            next_charge_in_us: u64::MAX
        }
    );
    assert_eq!(
        tracker.trigger(1, 2),
        TriggerOutcome::Consumed {
            remaining_charges: 0
        }
    );
    assert_eq!(tracker.next_charge_in_us(1, 2), Some(0));

    tracker.advance(1);
    assert_eq!(
        tracker
            .slot_state(1, 2)
            .expect("instant full")
            .current_charges,
        3
    );
    assert_eq!(
        tracker
            .slot_state(1, 2)
            .expect("instant full")
            .recharge_elapsed_us,
        0
    );

    tracker
        .register_slot_with_charges(
            1,
            CooldownSlotSpec {
                ability_id: 3,
                max_charges: 2,
                recharge_duration_us: u64::MAX,
                shared_group_id: Some(2),
                shared_lock_us: u64::MAX,
            },
            1,
        )
        .expect("huge duration");
    tracker.set_haste_bps(1, 3, MAX_HASTE_BPS).expect("10x");
    assert_eq!(
        tracker.trigger(1, 3),
        TriggerOutcome::Consumed {
            remaining_charges: 0
        }
    );
    tracker.advance(u64::MAX);
    assert_eq!(tracker.shared_group_remaining_us(1, 2), 0);
    assert!(tracker.slot_state(1, 3).expect("huge").current_charges <= 2);

    let mut cap_tracker = CooldownChargeTracker::new();
    for idx in 0..MAX_TRACKED_SLOTS {
        cap_tracker
            .register_slot(
                idx as u64,
                CooldownSlotSpec {
                    ability_id: 1,
                    max_charges: 1,
                    recharge_duration_us: 500,
                    shared_group_id: None,
                    shared_lock_us: 0,
                },
            )
            .expect("fill capacity");
    }
    assert_eq!(
        cap_tracker.register_slot(
            999_999,
            CooldownSlotSpec {
                ability_id: 1,
                max_charges: 1,
                recharge_duration_us: 500,
                shared_group_id: None,
                shared_lock_us: 0,
            },
        ),
        Err(CooldownTrackerError::SlotCapacityExceeded {
            max_slots: MAX_TRACKED_SLOTS
        })
    );
}

#[test]
fn state_hash_is_deterministic_order_independent_and_pie_zero_leak() {
    assert_eq!(
        COOLDOWN_CHARGE_TRACKER_HASH_DOMAIN,
        b"unbound.core.cooldown_charge_tracker.v1"
    );

    let baseline_tracker = CooldownChargeTracker::new();
    let baseline_hash = baseline_tracker.state_hash();
    assert_eq!(baseline_tracker.state_hash_hex().len(), 64);

    let mut a = CooldownChargeTracker::new();
    let mut b = CooldownChargeTracker::new();

    a.register_slot(1, dash_spec()).expect("a1");
    a.register_slot(2, blink_spec()).expect("a2");
    b.register_slot(2, blink_spec()).expect("b2");
    b.register_slot(1, dash_spec()).expect("b1");

    assert_eq!(a.state_hash(), b.state_hash());
    assert_ne!(a.state_hash(), baseline_hash);

    let _ = a.trigger(1, 1);
    let _ = b.trigger(1, 1);
    a.advance(123_456);
    b.advance(123_456);
    assert_eq!(a.state_hash(), b.state_hash());

    let pre_pie_hash = a.state_hash();
    a.capture_pie_snapshot();
    assert_eq!(a.participant_name(), "cooldown_charge_tracker");

    let _ = a.trigger(2, 2);
    a.advance(50_000);
    assert_ne!(a.state_hash(), pre_pie_hash);

    a.reset_pie_state();
    assert!(a.is_empty());
    assert_eq!(a.state_hash(), baseline_hash);

    a.restore_pie_snapshot();
    assert_eq!(a.state_hash(), pre_pie_hash);

    a.reset_for_pie();
    assert!(a.is_empty());
    assert_eq!(a.state_hash(), baseline_hash);
}
