use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    BAR_FILL_MAX_BPS, BarAnimatorConfig, BarAnimatorError, BarUnitId, BarVitalSample,
    SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_PIE_PARTICIPANT_NAME, SegmentedHealthShieldBarAnimator,
};

#[test]
fn segmented_bar_delay_hold_drain_and_heal_snap_up_invariants() {
    let config = BarAnimatorConfig {
        segment_unit_hp: 250,
        ghost_hold_ms: 300,
        ghost_drain_bps_per_sec: 4_000,
        low_health_threshold_bps: 2_500,
        danger_pulse_period_ms: 1_000,
        shield_break_flash_ms: 400,
        max_units: 8,
    };
    let mut animator = SegmentedHealthShieldBarAnimator::new(config).expect("valid config");

    // Initial full HP (1000/1000 => 4 full / 4 total segments) and 50% shield.
    animator
        .push_sample(BarUnitId(10), BarVitalSample::new(1_000, 1_000, 250, 500))
        .expect("insert unit");
    let initial = animator.snapshot(BarUnitId(10)).expect("snapshot");
    assert_eq!(initial.hp_fill_bps, 10_000);
    assert_eq!(initial.ghost_fill_bps, 10_000);
    assert_eq!(initial.shield_fill_bps, 5_000);
    assert_eq!(initial.full_segments, 4);
    assert_eq!(initial.total_segments, 4);
    assert_eq!(initial.danger_pulse_bps, 0);
    assert!(!initial.shield_break_flash_active);

    // Take 400 HP damage (600/1000 => 6000 bps, 2 full segments); ghost stays at 10_000 during hold.
    animator
        .push_sample(BarUnitId(10), BarVitalSample::new(600, 1_000, 250, 500))
        .expect("damage sample");

    let snaps = animator.advance(200);
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].hp_fill_bps, 6_000);
    assert_eq!(snaps[0].ghost_fill_bps, 10_000);
    assert_eq!(snaps[0].full_segments, 2);
    assert_eq!(snaps[0].total_segments, 4);

    // Advance 350ms: 100ms finishes hold, 250ms drains (4000 * 250 / 1000 = 1000 bps) -> 9000 bps.
    let snaps = animator.advance(350);
    assert_eq!(snaps[0].ghost_fill_bps, 9_000);
    assert!(snaps[0].ghost_fill_bps >= snaps[0].hp_fill_bps);

    // Advance 500ms: drains 2000 bps -> 7000 bps.
    let snaps = animator.advance(500);
    assert_eq!(snaps[0].ghost_fill_bps, 7_000);

    // Heal to 800/1000 (8000 bps > ghost 7000 bps): ghost must snap up immediately to 8000 bps.
    animator
        .push_sample(BarUnitId(10), BarVitalSample::new(800, 1_000, 250, 500))
        .expect("heal sample");
    let healed = animator.snapshot(BarUnitId(10)).expect("snapshot");
    assert_eq!(healed.hp_fill_bps, 8_000);
    assert_eq!(healed.ghost_fill_bps, 8_000);
    assert_eq!(healed.full_segments, 3);

    // Advance further: ghost remains clamped to hp_fill_bps.
    let snaps = animator.advance(1_000);
    assert_eq!(snaps[0].ghost_fill_bps, 8_000);
    assert_eq!(snaps[0].hp_fill_bps, 8_000);
}

#[test]
fn shield_break_flash_and_low_health_danger_pulse_lifecycle() {
    let config = BarAnimatorConfig {
        segment_unit_hp: 200,
        ghost_hold_ms: 100,
        ghost_drain_bps_per_sec: 5_000,
        low_health_threshold_bps: 3_000,
        danger_pulse_period_ms: 1_000,
        shield_break_flash_ms: 300,
        max_units: 4,
    };
    let mut animator = SegmentedHealthShieldBarAnimator::new(config).expect("valid config");

    animator
        .push_sample(BarUnitId(1), BarVitalSample::new(1_000, 1_000, 300, 300))
        .expect("initial sample");

    // Break shield (300 -> 0) and drop HP to 200/1000 (2000 bps <= 3000 bps threshold).
    animator
        .push_sample(BarUnitId(1), BarVitalSample::new(200, 1_000, 0, 300))
        .expect("shield break sample");

    let immediate = animator.snapshot(BarUnitId(1)).expect("snapshot");
    assert!(immediate.shield_break_flash_active);
    assert_eq!(immediate.shield_fill_bps, 0);
    assert_eq!(immediate.danger_pulse_bps, 0);

    // Advance 250ms: flash still active (50ms left), pulse at 250/1000 => 5000 bps.
    let snaps = animator.advance(250);
    assert!(snaps[0].shield_break_flash_active);
    assert_eq!(snaps[0].danger_pulse_bps, 5_000);

    // Advance 250ms: flash expired (0ms left), pulse at 500/1000 => peak 10_000 bps.
    let snaps = animator.advance(250);
    assert!(!snaps[0].shield_break_flash_active);
    assert_eq!(snaps[0].danger_pulse_bps, BAR_FILL_MAX_BPS);

    // Advance 250ms: pulse falling at 750/1000 => 5000 bps.
    let snaps = animator.advance(250);
    assert_eq!(snaps[0].danger_pulse_bps, 5_000);

    // Heal above threshold (500/1000 => 5000 bps > 3000 bps): danger pulse resets to 0.
    animator
        .push_sample(BarUnitId(1), BarVitalSample::new(500, 1_000, 0, 300))
        .expect("heal sample");
    let recovered = animator.snapshot(BarUnitId(1)).expect("snapshot");
    assert_eq!(recovered.danger_pulse_bps, 0);
}

#[test]
fn capacity_limit_ordering_and_insertion_order_independence() {
    let config = BarAnimatorConfig {
        max_units: 3,
        ..BarAnimatorConfig::default()
    };

    let samples = [
        (BarUnitId(42), BarVitalSample::new(750, 1_000, 100, 200)),
        (BarUnitId(7), BarVitalSample::new(150, 1_000, 0, 0)),
        (BarUnitId(19), BarVitalSample::new(500, 500, 500, 500)),
    ];

    let mut forward = SegmentedHealthShieldBarAnimator::new(config.clone()).expect("valid config");
    let mut reverse = SegmentedHealthShieldBarAnimator::new(config).expect("valid config");

    for &(id, sample) in &samples {
        forward.push_sample(id, sample).expect("insert forward");
    }
    for &(id, sample) in samples.iter().rev() {
        reverse.push_sample(id, sample).expect("insert reverse");
    }

    // Fourth distinct unit must fail with CapacityExceeded.
    assert_eq!(
        forward.push_sample(BarUnitId(99), BarVitalSample::new(100, 100, 0, 0)),
        Err(BarAnimatorError::CapacityExceeded)
    );

    // Updating an existing unit while full must succeed.
    forward
        .push_sample(BarUnitId(42), BarVitalSample::new(500, 1_000, 0, 200))
        .expect("update existing");
    reverse
        .push_sample(BarUnitId(42), BarVitalSample::new(500, 1_000, 0, 200))
        .expect("update existing");

    assert_eq!(forward.state_hash(), reverse.state_hash());

    let out_fwd = forward.advance(250);
    let out_rev = reverse.advance(250);
    assert_eq!(out_fwd, out_rev);
    assert_eq!(
        out_fwd.iter().map(|s| s.unit_id).collect::<Vec<_>>(),
        vec![BarUnitId(7), BarUnitId(19), BarUnitId(42)]
    );
    assert_eq!(forward.state_hash(), reverse.state_hash());
}

#[test]
fn pie_participant_snapshot_reset_and_restore_preserves_bit_exact_hash() {
    let config = BarAnimatorConfig::default();
    let mut animator = SegmentedHealthShieldBarAnimator::new(config.clone()).expect("valid config");
    assert_eq!(
        animator.participant_name(),
        SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_PIE_PARTICIPANT_NAME
    );

    // Editor state before PIE.
    animator
        .push_sample(BarUnitId(1), BarVitalSample::new(800, 1_000, 100, 400))
        .expect("editor insert");
    let pre_pie_hash = PieParticipant::state_hash(&animator);
    let pre_pie_snap = animator.snapshot(BarUnitId(1)).expect("editor snapshot");

    // Enter PIE: capture snapshot and reset to clean state.
    animator.capture_pie_snapshot();
    animator.reset_pie_state();

    let fresh = SegmentedHealthShieldBarAnimator::new(config).expect("valid config");
    assert_eq!(animator.unit_count(), 0);
    assert_eq!(animator.state_hash(), fresh.state_hash());
    assert!(animator.advance(100).is_empty());

    // Mutate heavily during PIE session.
    animator
        .push_sample(BarUnitId(88), BarVitalSample::new(1_000, 1_000, 200, 200))
        .expect("pie insert");
    animator
        .push_sample(BarUnitId(88), BarVitalSample::new(100, 1_000, 0, 200))
        .expect("pie damage");
    let _ = animator.advance(150);
    assert_ne!(animator.state_hash(), pre_pie_hash);
    assert_ne!(animator.state_hash(), fresh.state_hash());

    // Exit PIE: restore snapshot bit-for-bit.
    animator.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&animator), pre_pie_hash);
    assert_eq!(animator.unit_count(), 1);
    assert_eq!(animator.snapshot(BarUnitId(1)), Some(pre_pie_snap));
    assert!(animator.snapshot(BarUnitId(88)).is_none());
}
