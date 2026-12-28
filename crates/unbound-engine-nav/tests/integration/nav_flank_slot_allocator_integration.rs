use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    FlankRingConfig, FlankSlotAssignment, NavFlankSlotAllocator, SlotRingTier,
};

fn standard_ring_config() -> FlankRingConfig {
    FlankRingConfig {
        inner_slot_count: 4,
        inner_radius_mm: 2_000,
        outer_slot_count: 4,
        outer_radius_mm: 4_000,
        rebalance_hysteresis_mm: 500,
        lease_ttl_ms: 1_000,
    }
}

#[test]
fn angular_allocation_picks_nearest_slot_and_degrades_to_outer_when_inner_full() {
    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(1, [0, 0], standard_ring_config());

    let east = alloc
        .request_slot(1, 10, [2_100, 0], true, 0)
        .expect("east agent gets inner slot 0");
    assert_eq!(east.tier, SlotRingTier::InnerMelee);
    assert_eq!(east.slot_index, 0);
    assert_eq!(east.angle_mdeg, 0);
    assert_eq!(east.world_pos_mm, [2_000, 0]);

    let north = alloc
        .request_slot(1, 11, [0, 2_200], true, 0)
        .expect("north agent gets inner slot 1");
    assert_eq!(north.tier, SlotRingTier::InnerMelee);
    assert_eq!(north.slot_index, 1);
    assert_eq!(north.angle_mdeg, 90_000);
    assert_eq!(north.world_pos_mm, [0, 2_000]);

    let west = alloc
        .request_slot(1, 12, [-2_500, 0], true, 0)
        .expect("west agent gets inner slot 2");
    assert_eq!(west.tier, SlotRingTier::InnerMelee);
    assert_eq!(west.slot_index, 2);
    assert_eq!(west.angle_mdeg, 180_000);
    assert_eq!(west.world_pos_mm, [-2_000, 0]);

    let south = alloc
        .request_slot(1, 13, [0, -2_300], true, 0)
        .expect("south agent gets inner slot 3");
    assert_eq!(south.tier, SlotRingTier::InnerMelee);
    assert_eq!(south.slot_index, 3);
    assert_eq!(south.angle_mdeg, 270_000);
    assert_eq!(south.world_pos_mm, [0, -2_000]);

    let overflow = alloc
        .request_slot(1, 14, [4_100, 0], true, 0)
        .expect("fifth agent degrades to outer slot 0");
    assert_eq!(overflow.tier, SlotRingTier::OuterWait);
    assert_eq!(overflow.slot_index, 0);
    assert_eq!(overflow.angle_mdeg, 0);
    assert_eq!(overflow.world_pos_mm, [4_000, 0]);

    assert_eq!(alloc.active_assignment_count(), 5);
}

#[test]
fn blocked_sector_mask_skips_obstructed_slots_and_returns_none_when_all_blocked() {
    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(1, [0, 0], standard_ring_config());
    assert!(alloc.set_blocked_slots(1, SlotRingTier::InnerMelee, 0b0001));

    let a1 = alloc
        .request_slot(1, 20, [2_100, 50], true, 0)
        .expect("agent skips blocked slot 0 and picks slot 1");
    assert_eq!(a1.tier, SlotRingTier::InnerMelee);
    assert_eq!(a1.slot_index, 1);

    assert!(alloc.set_blocked_slots(1, SlotRingTier::InnerMelee, 0b1111));
    assert!(alloc.set_blocked_slots(1, SlotRingTier::OuterWait, 0b1111));
    assert!(alloc.request_slot(1, 21, [2_100, 0], true, 0).is_none());
    assert!(alloc.request_slot(1, 20, [2_100, 0], true, 0).is_none());
    assert!(alloc.agent_assignment(20).is_none());
}

#[test]
fn hysteresis_prevents_slot_oscillation_until_improvement_exceeds_threshold() {
    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(1, [0, 0], standard_ring_config());

    let initial = alloc
        .request_slot(1, 30, [2_000, 0], true, 0)
        .expect("agent gets inner slot 0");
    assert_eq!(initial.slot_index, 0);

    let retained = alloc
        .request_slot(1, 30, [1_300, 1_500], true, 100)
        .expect("agent retains slot 0 within 500mm hysteresis");
    assert_eq!(retained.slot_index, 0);

    let switched = alloc
        .request_slot(1, 30, [100, 1_900], true, 200)
        .expect("agent switches to slot 1 once gain exceeds 500mm");
    assert_eq!(switched.slot_index, 1);
}

#[test]
fn cross_target_request_automatically_releases_previous_slot_and_preserves_uniqueness() {
    let mut alloc = NavFlankSlotAllocator::new();
    let cfg = standard_ring_config();
    alloc.register_target(1, [0, 0], cfg);
    alloc.register_target(2, [20_000, 0], cfg);

    let first = alloc
        .request_slot(1, 40, [2_000, 0], true, 0)
        .expect("agent occupies target 1");
    assert_eq!(first.target_id, 1);
    assert_eq!(first.slot_index, 0);
    assert_eq!(alloc.target_assignments(1).len(), 1);

    let second = alloc
        .request_slot(2, 40, [22_000, 0], true, 100)
        .expect("agent moves to target 2");
    assert_eq!(second.target_id, 2);
    assert_eq!(second.slot_index, 0);
    assert_eq!(alloc.target_assignments(1).len(), 0);
    assert_eq!(alloc.target_assignments(2).len(), 1);
    assert_eq!(alloc.active_assignment_count(), 1);

    let replacement = alloc
        .request_slot(1, 41, [2_000, 0], true, 100)
        .expect("freed target 1 slot 0 is immediately reusable");
    assert_eq!(replacement.slot_index, 0);
}

#[test]
fn lease_expiration_reclaims_stale_slots_and_zero_delta_is_noop() {
    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(1, [0, 0], standard_ring_config());

    let _ = alloc
        .request_slot(1, 50, [2_000, 0], true, 0)
        .expect("agent 50 leases slot 0");
    assert_eq!(alloc.advance_ms(0), 0);
    assert_eq!(alloc.advance_ms(999), 0);
    assert_eq!(alloc.active_assignment_count(), 1);

    assert_eq!(alloc.advance_ms(1), 1);
    assert_eq!(alloc.active_assignment_count(), 0);
    assert!(alloc.agent_assignment(50).is_none());

    let fresh = alloc
        .request_slot(1, 51, [2_000, 0], true, 1_000)
        .expect("agent 51 acquires reclaimed slot 0");
    assert_eq!(fresh.slot_index, 0);
}

#[test]
fn rebalance_promotes_outer_agent_into_vacated_inner_slot_and_is_order_independent() {
    let run_scenario = |positions: &[(u64, [i64; 2])]| -> (Vec<FlankSlotAssignment>, [u8; 32]) {
        let mut alloc = NavFlankSlotAllocator::new();
        alloc.register_target(1, [0, 0], standard_ring_config());

        let _ = alloc.request_slot(1, 1, [2_000, 0], true, 0);
        let _ = alloc.request_slot(1, 2, [0, 2_000], true, 0);
        let _ = alloc.request_slot(1, 3, [-2_000, 0], true, 0);
        let _ = alloc.request_slot(1, 4, [0, -2_000], true, 0);
        let _ = alloc.request_slot(1, 5, [4_000, 0], true, 0);
        let _ = alloc.request_slot(1, 6, [0, 4_000], true, 0);

        assert!(alloc.release_agent(1));
        assert!(alloc.update_target_pos(1, [500, 0]));

        let assignments = alloc.rebalance_target(1, positions, 100);
        (assignments, alloc.state_hash())
    };

    let order_a = [
        (2, [500, 2_000]),
        (3, [-1_500, 0]),
        (4, [500, -2_000]),
        (5, [3_000, 0]),
        (6, [500, 4_500]),
    ];
    let order_b = [
        (6, [500, 4_500]),
        (4, [500, -2_000]),
        (5, [3_000, 0]),
        (2, [500, 2_000]),
        (3, [-1_500, 0]),
    ];

    let (assignments_a, hash_a) = run_scenario(&order_a);
    let (assignments_b, hash_b) = run_scenario(&order_b);

    assert_eq!(assignments_a, assignments_b);
    assert_eq!(hash_a, hash_b);

    let promoted = assignments_a
        .iter()
        .find(|a| a.agent_id == 5)
        .expect("agent 5 present");
    assert_eq!(promoted.tier, SlotRingTier::InnerMelee);
    assert_eq!(promoted.slot_index, 0);
    assert_eq!(promoted.world_pos_mm, [2_500, 0]);

    let still_outer = assignments_a
        .iter()
        .find(|a| a.agent_id == 6)
        .expect("agent 6 present");
    assert_eq!(still_outer.tier, SlotRingTier::OuterWait);
}

#[test]
fn state_hash_is_deterministic_and_reset_for_pie_matches_fresh_instance() {
    let baseline = NavFlankSlotAllocator::new();
    let baseline_hash = baseline.state_hash();

    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(1, [1_000, -1_000], standard_ring_config());
    let _ = alloc.request_slot(1, 70, [3_000, -1_000], true, 250);
    let _ = alloc.advance_ms(100);
    let active_hash = alloc.state_hash();
    assert_ne!(active_hash, baseline_hash);

    alloc.capture_pie_snapshot();
    let _ = alloc.request_slot(1, 71, [1_000, 1_000], true, 400);
    assert_ne!(alloc.state_hash(), active_hash);

    alloc.restore_pie_snapshot();
    assert_eq!(alloc.state_hash(), active_hash);

    alloc.reset_for_pie();
    assert_eq!(alloc.state_hash(), baseline_hash);
    assert_eq!(alloc.target_count(), 0);
    assert_eq!(alloc.active_assignment_count(), 0);
    assert_eq!(alloc.current_time_ms(), 0);
}

#[test]
fn remove_target_clears_all_occupants_and_zero_radius_inner_falls_back_to_outer() {
    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(
        7,
        [0, 0],
        FlankRingConfig {
            inner_slot_count: 4,
            inner_radius_mm: 0,
            outer_slot_count: 2,
            outer_radius_mm: 3_000,
            rebalance_hysteresis_mm: 100,
            lease_ttl_ms: 2_000,
        },
    );

    let assigned = alloc
        .request_slot(7, 80, [3_000, 0], true, 0)
        .expect("zero inner radius degrades cleanly to outer slot");
    assert_eq!(assigned.tier, SlotRingTier::OuterWait);
    assert_eq!(assigned.slot_index, 0);

    assert!(alloc.remove_target(7));
    assert!(!alloc.remove_target(7));
    assert_eq!(alloc.active_assignment_count(), 0);
    assert!(alloc.agent_assignment(80).is_none());
}

#[test]
fn prefer_outer_only_uses_outer_ring_and_rebalance_relocates_newly_blocked_occupants() {
    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(1, [0, 0], standard_ring_config());

    let ranged = alloc
        .request_slot(1, 90, [4_200, 0], false, 0)
        .expect("ranged agent acquires outer slot 0");
    assert_eq!(ranged.tier, SlotRingTier::OuterWait);
    assert_eq!(ranged.slot_index, 0);

    let melee = alloc
        .request_slot(1, 91, [2_100, 0], true, 0)
        .expect("melee agent acquires inner slot 0");
    assert_eq!(melee.tier, SlotRingTier::InnerMelee);
    assert_eq!(melee.slot_index, 0);

    assert!(alloc.set_blocked_slots(1, SlotRingTier::InnerMelee, 0b0001));
    let updated = alloc.rebalance_target(1, &[(90, [4_200, 0]), (91, [2_100, 100])], 50);
    let relocated = updated
        .iter()
        .find(|a| a.agent_id == 91)
        .expect("melee agent relocated off blocked slot 0");
    assert_eq!(relocated.tier, SlotRingTier::InnerMelee);
    assert_ne!(relocated.slot_index, 0);
}

#[test]
fn large_ring_over_64_slots_and_config_shrink_never_panic() {
    let mut alloc = NavFlankSlotAllocator::new();
    alloc.register_target(
        10,
        [0, 0],
        FlankRingConfig {
            inner_slot_count: 72,
            inner_radius_mm: 5_000,
            outer_slot_count: 0,
            outer_radius_mm: 0,
            rebalance_hysteresis_mm: 100,
            lease_ttl_ms: 2_000,
        },
    );
    assert!(alloc.set_blocked_slots(10, SlotRingTier::InnerMelee, u64::MAX));
    let slot = alloc
        .request_slot(10, 200, [5_000, 0], true, 0)
        .expect("slots >= 64 remain unblocked without shift overflow");
    assert!(slot.slot_index >= 64);

    alloc.register_target(
        10,
        [0, 0],
        FlankRingConfig {
            inner_slot_count: 4,
            inner_radius_mm: 5_000,
            outer_slot_count: 0,
            outer_radius_mm: 0,
            rebalance_hysteresis_mm: 100,
            lease_ttl_ms: 2_000,
        },
    );
    assert!(alloc.agent_assignment(200).is_none());
    assert_eq!(alloc.active_assignment_count(), 0);
}
