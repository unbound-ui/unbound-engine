use unbound_engine_input::{
    AIM_ASSIST_BPS_SCALE, AIM_ASSIST_MAGNETISM_FILTER_HASH_DOMAIN, AIM_ASSIST_STICK_MAX,
    AIM_ASSIST_STICK_MIN, AimAssistConfig, AimAssistMagnetismFilter, AimTargetCandidate,
};

fn default_test_config() -> AimAssistConfig {
    AimAssistConfig {
        slowdown_outer_mdeg: 8_000,
        slowdown_inner_mdeg: 2_000,
        min_sensitivity_bps: 4_000,
        magnetism_strength_bps: 5_000,
        require_stick_engagement: true,
        engagement_threshold: 1_500,
        switch_hysteresis_mdeg: 1_000,
        lock_grace_ms: 150,
    }
}

#[test]
fn slowdown_curve_scales_stick_proportionally_and_clamps_invariants() {
    let mut filter = AimAssistMagnetismFilter::new(default_test_config());

    let inner_target = AimTargetCandidate::new(1, 1_500, 0, 500, 12_000, 100);
    let inner_out = filter.filter_step(0, 8_000, -4_000, &[inner_target], 16);
    assert_eq!(inner_out.locked_target_id, Some(1));
    assert_eq!(inner_out.sensitivity_scale_bps, 4_000);
    assert_eq!(inner_out.filtered_stick_x, 3_200);
    assert_eq!(inner_out.filtered_stick_y, -1_600);

    let mid_target = AimTargetCandidate::new(1, 5_000, 0, 0, 12_000, 100);
    let mid_out = filter.filter_step(0, 8_000, -4_000, &[mid_target], 16);
    assert_eq!(mid_out.sensitivity_scale_bps, 7_000);
    assert_eq!(mid_out.filtered_stick_x, 5_600);
    assert_eq!(mid_out.filtered_stick_y, -2_800);

    let outer_edge = AimTargetCandidate::new(1, 8_000, 0, 0, 12_000, 100);
    let edge_out = filter.filter_step(0, 12_500, -12_500, &[outer_edge], 16);
    assert_eq!(edge_out.sensitivity_scale_bps, AIM_ASSIST_BPS_SCALE);
    assert_eq!(edge_out.filtered_stick_x, AIM_ASSIST_STICK_MAX);
    assert_eq!(edge_out.filtered_stick_y, AIM_ASSIST_STICK_MIN);
}

#[test]
fn magnetism_requires_stick_engagement_and_never_overshoots_target() {
    let mut filter = AimAssistMagnetismFilter::new(default_test_config());
    let target = AimTargetCandidate::new(10, 2_000, -1_000, 500, 8_000, 100);

    let stationary = filter.filter_step(0, 0, 0, &[target], 16);
    assert_eq!(stationary.locked_target_id, Some(10));
    assert_eq!(stationary.magnetism_delta_yaw_mdeg, 0);
    assert_eq!(stationary.magnetism_delta_pitch_mdeg, 0);

    let below_threshold = filter.filter_step(0, 1_000, 1_000, &[target], 16);
    assert_eq!(below_threshold.magnetism_delta_yaw_mdeg, 0);
    assert_eq!(below_threshold.magnetism_delta_pitch_mdeg, 0);

    let engaged_short = filter.filter_step(0, 2_000, 0, &[target], 16);
    assert!(engaged_short.magnetism_delta_yaw_mdeg > 0);
    assert!(engaged_short.magnetism_delta_yaw_mdeg <= target.offset_yaw_mdeg);
    assert!(engaged_short.magnetism_delta_pitch_mdeg < 0);
    assert!(engaged_short.magnetism_delta_pitch_mdeg >= target.offset_pitch_mdeg);

    let engaged_long = filter.filter_step(0, 2_000, 0, &[target], 5_000);
    assert!(engaged_long.magnetism_delta_yaw_mdeg >= engaged_short.magnetism_delta_yaw_mdeg);
    assert!(engaged_long.magnetism_delta_yaw_mdeg <= target.offset_yaw_mdeg);
    assert!(engaged_long.magnetism_delta_pitch_mdeg <= engaged_short.magnetism_delta_pitch_mdeg);
    assert!(engaged_long.magnetism_delta_pitch_mdeg >= target.offset_pitch_mdeg);

    let zero_dt = filter.filter_step(0, 5_000, 0, &[target], 0);
    assert_eq!(zero_dt.magnetism_delta_yaw_mdeg, 0);
    assert_eq!(zero_dt.magnetism_delta_pitch_mdeg, 0);
}

#[test]
fn magnetism_works_when_stick_engagement_requirement_disabled() {
    let mut cfg = default_test_config();
    cfg.require_stick_engagement = false;
    let mut filter = AimAssistMagnetismFilter::new(cfg);
    let target = AimTargetCandidate::new(11, -1_500, 1_200, 300, 5_000, 100);

    let out = filter.filter_step(0, 0, 0, &[target], 50);
    assert_eq!(out.locked_target_id, Some(11));
    assert!(out.magnetism_delta_yaw_mdeg < 0);
    assert!(out.magnetism_delta_pitch_mdeg > 0);
}

#[test]
fn target_switch_hysteresis_prevents_oscillation_until_margin_exceeded() {
    let mut filter = AimAssistMagnetismFilter::new(default_test_config());

    let target_a = AimTargetCandidate::new(100, 2_000, 0, 0, 10_000, 100);
    let first = filter.filter_step(0, 2_000, 0, &[target_a], 16);
    assert_eq!(first.locked_target_id, Some(100));

    let challenger_within_hysteresis = AimTargetCandidate::new(200, 1_200, 0, 0, 10_000, 100);
    let kept = filter.filter_step(0, 2_000, 0, &[target_a, challenger_within_hysteresis], 16);
    assert_eq!(kept.locked_target_id, Some(100));

    let challenger_beyond_hysteresis = AimTargetCandidate::new(200, 900, 0, 0, 10_000, 100);
    let switched = filter.filter_step(0, 2_000, 0, &[target_a, challenger_beyond_hysteresis], 16);
    assert_eq!(switched.locked_target_id, Some(200));
    assert_eq!(filter.locked_target(0), Some(200));
}

#[test]
fn lock_grace_window_retains_target_across_brief_occlusion_then_releases() {
    let mut filter = AimAssistMagnetismFilter::new(default_test_config());
    let target = AimTargetCandidate::new(77, 1_500, 0, 200, 9_000, 100);

    let acquired = filter.filter_step(0, 2_000, 0, &[target], 16);
    assert_eq!(acquired.locked_target_id, Some(77));
    assert_eq!(filter.lock_grace_remaining_ms(0), 150);

    let occluded_1 = filter.filter_step(0, 2_000, 0, &[], 50);
    assert_eq!(occluded_1.locked_target_id, Some(77));
    assert_eq!(occluded_1.sensitivity_scale_bps, AIM_ASSIST_BPS_SCALE);
    assert_eq!(occluded_1.magnetism_delta_yaw_mdeg, 0);
    assert_eq!(filter.lock_grace_remaining_ms(0), 100);

    let occluded_zero_dt = filter.filter_step(0, 2_000, 0, &[], 0);
    assert_eq!(occluded_zero_dt.locked_target_id, Some(77));
    assert_eq!(filter.lock_grace_remaining_ms(0), 100);

    let reappeared = filter.filter_step(0, 2_000, 0, &[target], 16);
    assert_eq!(reappeared.locked_target_id, Some(77));
    assert_eq!(filter.lock_grace_remaining_ms(0), 150);

    let _ = filter.filter_step(0, 2_000, 0, &[], 100);
    assert_eq!(filter.locked_target(0), Some(77));
    assert_eq!(filter.lock_grace_remaining_ms(0), 50);

    let fallback = AimTargetCandidate::new(88, 1_800, 0, 0, 9_000, 100);
    let expired_and_reacquired = filter.filter_step(0, 2_000, 0, &[fallback], 50);
    assert_eq!(expired_and_reacquired.locked_target_id, Some(88));
    assert_eq!(filter.locked_target(0), Some(88));

    assert!(filter.clear_player_lock(0));
    assert!(!filter.clear_player_lock(0));
    assert_eq!(filter.locked_target(0), None);
}

#[test]
fn candidate_order_permutation_invariance_and_target_id_tie_breaking() {
    let cfg = default_test_config();
    let tied_candidates = [
        AimTargetCandidate::new(30, 2_500, 0, 100, 10_000, 100),
        AimTargetCandidate::new(10, 2_500, 0, 100, 10_000, 100),
        AimTargetCandidate::new(20, 2_500, 0, 100, 10_000, 100),
    ];
    let reversed_candidates = [tied_candidates[2], tied_candidates[1], tied_candidates[0]];
    let rotated_candidates = [tied_candidates[1], tied_candidates[2], tied_candidates[0]];

    let mut f1 = AimAssistMagnetismFilter::new(cfg);
    let mut f2 = AimAssistMagnetismFilter::new(cfg);
    let mut f3 = AimAssistMagnetismFilter::new(cfg);

    let o1 = f1.filter_step(0, 3_000, -1_500, &tied_candidates, 16);
    let o2 = f2.filter_step(0, 3_000, -1_500, &reversed_candidates, 16);
    let o3 = f3.filter_step(0, 3_000, -1_500, &rotated_candidates, 16);

    assert_eq!(o1.locked_target_id, Some(10));
    assert_eq!(o1, o2);
    assert_eq!(o1, o3);
    assert_eq!(f1.state_hash(), f2.state_hash());
    assert_eq!(f1.state_hash(), f3.state_hash());
}

#[test]
fn multi_player_configs_locks_state_hash_and_pie_reset_isolation() {
    let base_cfg = default_test_config();
    let baseline = AimAssistMagnetismFilter::new(base_cfg);
    let mut filter = AimAssistMagnetismFilter::new(base_cfg);

    let mut p2_cfg = base_cfg;
    p2_cfg.min_sensitivity_bps = 2_500;
    p2_cfg.magnetism_strength_bps = 8_000;
    filter.set_player_config(2, p2_cfg);

    let t1 = AimTargetCandidate::new(1, 1_000, 0, 0, 5_000, 100);
    let t2 = AimTargetCandidate::new(2, 1_000, 0, 0, 5_000, 100);

    let out_p1 = filter.filter_step(1, 5_000, 0, &[t1], 16);
    let out_p2 = filter.filter_step(2, 5_000, 0, &[t2], 16);

    assert_eq!(out_p1.locked_target_id, Some(1));
    assert_eq!(out_p1.sensitivity_scale_bps, 4_000);
    assert_eq!(out_p2.locked_target_id, Some(2));
    assert_eq!(out_p2.sensitivity_scale_bps, 2_500);
    assert!(out_p2.magnetism_delta_yaw_mdeg > out_p1.magnetism_delta_yaw_mdeg);

    let hash_with_locks = filter.state_hash();
    assert_ne!(hash_with_locks, baseline.state_hash());
    assert_eq!(
        AIM_ASSIST_MAGNETISM_FILTER_HASH_DOMAIN,
        "unbound.input.aim_assist_magnetism_filter.v1"
    );

    filter.reset_for_pie();
    assert_eq!(filter.locked_target(1), None);
    assert_eq!(filter.locked_target(2), None);
    assert_eq!(filter.player_config(2), p2_cfg);

    let mut expected_after_reset = AimAssistMagnetismFilter::new(base_cfg);
    expected_after_reset.set_player_config(2, p2_cfg);
    assert_eq!(filter.state_hash(), expected_after_reset.state_hash());

    assert_eq!(filter.clear_player_config(2), Some(p2_cfg));
    assert_eq!(filter.state_hash(), baseline.state_hash());
}

#[test]
fn boundary_and_degraded_inputs_never_panic_and_preserve_invariants() {
    let cases = [
        AimAssistConfig {
            slowdown_outer_mdeg: 0,
            slowdown_inner_mdeg: 0,
            min_sensitivity_bps: 4_000,
            magnetism_strength_bps: 5_000,
            require_stick_engagement: true,
            engagement_threshold: 1_000,
            switch_hysteresis_mdeg: 500,
            lock_grace_ms: 100,
        },
        AimAssistConfig {
            slowdown_outer_mdeg: 1_000,
            slowdown_inner_mdeg: 5_000,
            min_sensitivity_bps: 3_000,
            magnetism_strength_bps: 10_000,
            require_stick_engagement: false,
            engagement_threshold: u16::MAX,
            switch_hysteresis_mdeg: u32::MAX,
            lock_grace_ms: 0,
        },
        AimAssistConfig {
            slowdown_outer_mdeg: u32::MAX,
            slowdown_inner_mdeg: 0,
            min_sensitivity_bps: 0,
            magnetism_strength_bps: u16::MAX,
            require_stick_engagement: true,
            engagement_threshold: 0,
            switch_hysteresis_mdeg: 0,
            lock_grace_ms: u32::MAX,
        },
    ];

    let candidates = [
        AimTargetCandidate::new(1, i32::MIN, i32::MAX, 0, u64::MAX, 0),
        AimTargetCandidate::new(2, i32::MAX, i32::MIN, u32::MAX, 0, u16::MAX),
    ];

    for cfg in cases {
        let mut filter = AimAssistMagnetismFilter::new(cfg);
        let min_bound = cfg.min_sensitivity_bps.min(AIM_ASSIST_BPS_SCALE);
        for &(sx, sy, dt) in &[
            (0, 0, 0),
            (i32::MIN, i32::MAX, 16),
            (i32::MAX, i32::MIN, u32::MAX),
        ] {
            let out_empty = filter.filter_step(0, sx, sy, &[], dt);
            assert!(out_empty.filtered_stick_x >= AIM_ASSIST_STICK_MIN);
            assert!(out_empty.filtered_stick_x <= AIM_ASSIST_STICK_MAX);
            assert!(out_empty.filtered_stick_y >= AIM_ASSIST_STICK_MIN);
            assert!(out_empty.filtered_stick_y <= AIM_ASSIST_STICK_MAX);
            assert!(out_empty.sensitivity_scale_bps >= min_bound);
            assert!(out_empty.sensitivity_scale_bps <= AIM_ASSIST_BPS_SCALE);

            let out_full = filter.filter_step(0, sx, sy, &candidates, dt);
            assert!(out_full.filtered_stick_x >= AIM_ASSIST_STICK_MIN);
            assert!(out_full.filtered_stick_x <= AIM_ASSIST_STICK_MAX);
            assert!(out_full.filtered_stick_y >= AIM_ASSIST_STICK_MIN);
            assert!(out_full.filtered_stick_y <= AIM_ASSIST_STICK_MAX);
            assert!(out_full.sensitivity_scale_bps >= min_bound);
            assert!(out_full.sensitivity_scale_bps <= AIM_ASSIST_BPS_SCALE);
        }
    }
}
