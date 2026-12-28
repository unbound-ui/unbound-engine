use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    CooldownDisplayLabel, CooldownSlotConfig, RADIAL_COOLDOWN_SWEEP_PIE_PARTICIPANT_NAME,
    RadialCooldownSweepTracker, SWEEP_ANGLE_MAX_MDEG, SWEEP_PROGRESS_MAX_BPS, SweepSource,
};

fn slot_cfg(slot_id: u32, gcd_group_id: u16, max_charges: u8) -> CooldownSlotConfig {
    CooldownSlotConfig {
        slot_id,
        gcd_group_id,
        max_charges,
        ready_pulse_duration_ms: 500,
        subsecond_threshold_ms: 1_000,
    }
}

#[test]
fn radial_cooldown_sweep_basic_decay_and_ready_pulse() {
    let mut tracker = RadialCooldownSweepTracker::new();
    tracker.register_slot(slot_cfg(10, 1, 1));
    tracker.sync_slot_cooldown(10, 4_000, 4_000, 0);

    let s0 = tracker.snapshot_slot(10).expect("slot 10 exists");
    assert_eq!(s0.active_source, SweepSource::SlotCooldown);
    assert_eq!(s0.remaining_ms, 4_000);
    assert_eq!(s0.total_ms, 4_000);
    assert_eq!(s0.sweep_progress_bps, SWEEP_PROGRESS_MAX_BPS);
    assert_eq!(s0.sweep_angle_mdeg, SWEEP_ANGLE_MAX_MDEG);
    assert_eq!(s0.ready_pulse_bps, 0);
    assert_eq!(s0.charges_available, 0);
    assert_eq!(s0.display_label, CooldownDisplayLabel::Seconds(4));

    tracker.advance_ms(3_250);
    let s1 = tracker.snapshot_slot(10).expect("slot 10 exists");
    assert_eq!(s1.active_source, SweepSource::SlotCooldown);
    assert_eq!(s1.remaining_ms, 750);
    assert_eq!(s1.sweep_progress_bps, 1_875);
    assert_eq!(s1.sweep_angle_mdeg, 67_500);
    assert_eq!(s1.ready_pulse_bps, 0);
    assert_eq!(
        s1.display_label,
        CooldownDisplayLabel::Tenths {
            whole_sec: 0,
            tenth: 8
        }
    );

    tracker.advance_ms(750);
    let s2 = tracker.snapshot_slot(10).expect("slot 10 exists");
    assert_eq!(s2.active_source, SweepSource::None);
    assert_eq!(s2.remaining_ms, 0);
    assert_eq!(s2.sweep_progress_bps, 0);
    assert_eq!(s2.sweep_angle_mdeg, 0);
    assert_eq!(s2.charges_available, 1);
    assert_eq!(s2.ready_pulse_bps, SWEEP_PROGRESS_MAX_BPS);
    assert_eq!(s2.display_label, CooldownDisplayLabel::Hidden);

    tracker.advance_ms(250);
    let s3 = tracker.snapshot_slot(10).expect("slot 10 exists");
    assert_eq!(s3.ready_pulse_bps, 5_000);

    tracker.advance_ms(250);
    let s4 = tracker.snapshot_slot(10).expect("slot 10 exists");
    assert_eq!(s4.ready_pulse_bps, 0);
}

#[test]
fn radial_cooldown_gcd_arbitration_and_group_isolation() {
    let mut tracker = RadialCooldownSweepTracker::new();
    tracker.register_slot(slot_cfg(1, 10, 1));
    tracker.register_slot(slot_cfg(2, 10, 1));
    tracker.register_slot(slot_cfg(3, 20, 1));
    tracker.register_slot(slot_cfg(4, 0, 1));

    tracker.sync_slot_cooldown(1, 3_000, 6_000, 0);
    tracker.sync_slot_cooldown(2, 500, 2_000, 0);
    tracker.trigger_gcd(10, 1_500);
    tracker.trigger_gcd(0, 9_999);

    let snap1 = tracker.snapshot_slot(1).expect("slot 1");
    assert_eq!(snap1.active_source, SweepSource::SlotCooldown);
    assert_eq!(snap1.remaining_ms, 3_000);
    assert_eq!(snap1.sweep_progress_bps, 5_000);

    let snap2 = tracker.snapshot_slot(2).expect("slot 2");
    assert_eq!(snap2.active_source, SweepSource::GlobalCooldown);
    assert_eq!(snap2.remaining_ms, 1_500);
    assert_eq!(snap2.total_ms, 1_500);
    assert_eq!(snap2.sweep_progress_bps, SWEEP_PROGRESS_MAX_BPS);

    let snap3 = tracker.snapshot_slot(3).expect("slot 3");
    assert_eq!(snap3.active_source, SweepSource::None);

    let snap4 = tracker.snapshot_slot(4).expect("slot 4");
    assert_eq!(snap4.active_source, SweepSource::None);

    tracker.advance_ms(1_500);
    let snap2_after = tracker.snapshot_slot(2).expect("slot 2");
    assert_eq!(snap2_after.active_source, SweepSource::None);
    assert_eq!(snap2_after.charges_available, 1);
    assert_eq!(snap2_after.ready_pulse_bps, SWEEP_PROGRESS_MAX_BPS);

    tracker.trigger_gcd(20, 1_000);
    assert_eq!(
        tracker.snapshot_slot(3).expect("slot 3").active_source,
        SweepSource::GlobalCooldown
    );
    tracker.clear_gcd(20);
    assert_eq!(
        tracker.snapshot_slot(3).expect("slot 3").active_source,
        SweepSource::None
    );
}

#[test]
fn radial_cooldown_multi_charge_recharge_and_o1_large_delta() {
    let mut tracker = RadialCooldownSweepTracker::new();
    tracker.register_slot(slot_cfg(5, 0, 3));
    tracker.sync_slot_cooldown(5, 2_000, 2_000, 0);

    tracker.advance_ms(2_500);
    let s1 = tracker.snapshot_slot(5).expect("slot 5");
    assert_eq!(s1.charges_available, 1);
    assert_eq!(s1.remaining_ms, 1_500);
    assert_eq!(s1.total_ms, 2_000);
    assert_eq!(s1.active_source, SweepSource::SlotCooldown);
    assert_eq!(s1.ready_pulse_bps, 0);

    tracker.advance_ms(10_000);
    let s2 = tracker.snapshot_slot(5).expect("slot 5");
    assert_eq!(s2.charges_available, 3);
    assert_eq!(s2.remaining_ms, 0);
    assert_eq!(s2.active_source, SweepSource::None);
}

#[test]
fn radial_cooldown_all_snapshots_sorted_and_deterministic_step_invariance() {
    let mut a = RadialCooldownSweepTracker::new();
    let mut b = RadialCooldownSweepTracker::new();

    for id in [42_u32, 3, 19] {
        a.register_slot(slot_cfg(id, 2, 2));
    }
    for id in [3_u32, 19, 42] {
        b.register_slot(slot_cfg(id, 2, 2));
    }

    a.sync_slot_cooldown(42, 1_200, 2_000, 0);
    b.sync_slot_cooldown(42, 1_200, 2_000, 0);
    a.trigger_gcd(2, 1_000);
    b.trigger_gcd(2, 1_000);

    a.advance_ms(1_350);
    b.advance_ms(600);
    b.advance_ms(600);
    b.advance_ms(150);

    assert_eq!(a.state_hash(), b.state_hash());
    assert_eq!(a.state_hash_hex(), b.state_hash_hex());
    assert_eq!(a.all_snapshots(), b.all_snapshots());
    let ids: Vec<u32> = a.all_snapshots().iter().map(|s| s.slot_id).collect();
    assert_eq!(ids, vec![3, 19, 42]);
}

#[test]
fn radial_cooldown_pie_participant_roundtrip_and_zero_residual_reset() {
    let empty_hash = RadialCooldownSweepTracker::new().state_hash();
    let mut tracker = RadialCooldownSweepTracker::new();
    assert_eq!(
        tracker.participant_name(),
        RADIAL_COOLDOWN_SWEEP_PIE_PARTICIPANT_NAME
    );

    tracker.register_slot(slot_cfg(100, 4, 2));
    tracker.sync_slot_cooldown(100, 1_800, 3_000, 1);
    tracker.trigger_gcd(4, 1_200);
    tracker.advance_ms(300);

    let active_hash = PieParticipant::state_hash(&tracker);
    assert_ne!(active_hash, empty_hash);

    tracker.capture_pie_snapshot();
    tracker.reset_pie_state();
    assert_eq!(tracker.state_hash(), empty_hash);
    assert!(tracker.all_snapshots().is_empty());

    tracker.restore_pie_snapshot();
    assert_eq!(tracker.state_hash(), active_hash);
    let restored = tracker.snapshot_slot(100).expect("restored slot");
    assert_eq!(restored.remaining_ms, 1_500);

    tracker.reset_for_pie();
    assert_eq!(tracker.state_hash(), empty_hash);
}
