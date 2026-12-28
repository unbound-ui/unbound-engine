use unbound_engine_animation::{
    MAX_FALLBACK_STEP_DISPLACEMENT_MM, MOTION_WARP_BPS_SCALE, MOTION_WARP_HASH_DOMAIN,
    MotionWarpTargetAligner, WarpStepInput, WarpTargetAnchor, WarpWindowSpec,
};
use unbound_engine_core::PieParticipant;

fn default_window(start_ms: u32, end_ms: u32) -> WarpWindowSpec {
    WarpWindowSpec {
        window_id: 1,
        start_ms,
        end_ms,
        min_scale_bps: 5_000,
        max_scale_bps: 25_000,
        max_yaw_rate_mdeg_per_sec: 360_000,
        warp_translation: true,
        warp_rotation: true,
    }
}

#[test]
fn translation_and_rotation_converge_to_target_with_stop_offset() {
    let mut aligner = MotionWarpTargetAligner::new();
    aligner.begin_warp(
        10,
        default_window(100, 600),
        WarpTargetAnchor {
            position_mm: [0, 0, 2_000],
            yaw_mdeg: 90_000,
            stop_offset_mm: 500,
        },
    );

    let mut pos = [0_i64, 0, 0];
    let mut yaw = 0_i32;

    for step in 0..5_u32 {
        let remaining_steps = i64::from(5 - step);
        let out = aligner.evaluate_step(&WarpStepInput {
            actor_id: 10,
            clip_time_ms: 100 + step * 100,
            delta_ms: 100,
            current_pos_mm: pos,
            current_yaw_mdeg: yaw,
            raw_root_delta_mm: [0, 0, 200],
            raw_root_yaw_mdeg: 0,
            remaining_authored_delta_mm: [0, 0, 200 * remaining_steps],
        });
        assert!(out.in_window);
        assert!(!out.clamped);
        assert_eq!(out.applied_scale_bps, 15_000);
        for axis in 0..3 {
            pos[axis] += out.warped_delta_mm[axis];
        }
        yaw += out.warped_yaw_mdeg;
    }

    assert_eq!(pos, [0, 0, 1_500]);
    assert_eq!(yaw, 90_000);
    let state = aligner.actor_state(10).expect("actor state exists");
    assert_eq!(state.evaluated_steps, 5);
    assert_eq!(state.accumulated_translation_error_mm, [0, 0, 500]);
    assert_eq!(state.accumulated_yaw_error_mdeg, 90_000);
}

#[test]
fn scale_and_yaw_rate_clamping_enforce_bounds() {
    let mut aligner = MotionWarpTargetAligner::new();
    aligner.begin_warp(
        20,
        WarpWindowSpec {
            window_id: 2,
            start_ms: 0,
            end_ms: 200,
            min_scale_bps: 8_000,
            max_scale_bps: 15_000,
            max_yaw_rate_mdeg_per_sec: 90_000,
            warp_translation: true,
            warp_rotation: true,
        },
        WarpTargetAnchor {
            position_mm: [0, 0, 10_000],
            yaw_mdeg: 170_000,
            stop_offset_mm: 0,
        },
    );

    let out_high = aligner.evaluate_step(&WarpStepInput {
        actor_id: 20,
        clip_time_ms: 0,
        delta_ms: 100,
        current_pos_mm: [0, 0, 0],
        current_yaw_mdeg: -170_000,
        raw_root_delta_mm: [0, 0, 500],
        raw_root_yaw_mdeg: 0,
        remaining_authored_delta_mm: [0, 0, 1_000],
    });
    assert!(out_high.in_window);
    assert!(out_high.clamped);
    assert_eq!(out_high.applied_scale_bps, 15_000);
    assert_eq!(out_high.warped_delta_mm, [0, 0, 750]);
    assert_eq!(out_high.warped_yaw_mdeg, -9_000);

    assert!(aligner.update_target(
        20,
        WarpTargetAnchor {
            position_mm: [0, 0, 100],
            yaw_mdeg: -170_000,
            stop_offset_mm: 0,
        },
    ));
    let out_low = aligner.evaluate_step(&WarpStepInput {
        actor_id: 20,
        clip_time_ms: 100,
        delta_ms: 100,
        current_pos_mm: [0, 0, 0],
        current_yaw_mdeg: -170_000,
        raw_root_delta_mm: [0, 0, 500],
        raw_root_yaw_mdeg: 0,
        remaining_authored_delta_mm: [0, 0, 1_000],
    });
    assert!(out_low.in_window);
    assert!(out_low.clamped);
    assert_eq!(out_low.applied_scale_bps, 8_000);
    assert_eq!(out_low.warped_delta_mm, [0, 0, 400]);
    assert_eq!(out_low.warped_yaw_mdeg, 0);
}

#[test]
fn zero_remaining_authored_delta_uses_bounded_linear_fill_without_div_zero() {
    let mut aligner = MotionWarpTargetAligner::new();
    aligner.begin_warp(
        30,
        WarpWindowSpec {
            window_id: 3,
            start_ms: 0,
            end_ms: 400,
            min_scale_bps: 5_000,
            max_scale_bps: 20_000,
            max_yaw_rate_mdeg_per_sec: 180_000,
            warp_translation: true,
            warp_rotation: false,
        },
        WarpTargetAnchor {
            position_mm: [400, 0, 0],
            yaw_mdeg: 0,
            stop_offset_mm: 0,
        },
    );

    let out_unclamped = aligner.evaluate_step(&WarpStepInput {
        actor_id: 30,
        clip_time_ms: 0,
        delta_ms: 100,
        current_pos_mm: [0, 0, 0],
        current_yaw_mdeg: 0,
        raw_root_delta_mm: [0, 0, 0],
        raw_root_yaw_mdeg: 2_500,
        remaining_authored_delta_mm: [0, 0, 0],
    });
    assert!(out_unclamped.in_window);
    assert!(!out_unclamped.clamped);
    assert_eq!(out_unclamped.warped_delta_mm, [100, 0, 0]);
    assert_eq!(out_unclamped.warped_yaw_mdeg, 2_500);

    aligner.begin_warp(
        31,
        WarpWindowSpec {
            window_id: 4,
            start_ms: 0,
            end_ms: 100,
            min_scale_bps: 5_000,
            max_scale_bps: 100_000,
            max_yaw_rate_mdeg_per_sec: 180_000,
            warp_translation: true,
            warp_rotation: false,
        },
        WarpTargetAnchor {
            position_mm: [100_000, 0, 0],
            yaw_mdeg: 0,
            stop_offset_mm: 0,
        },
    );

    let out_clamped = aligner.evaluate_step(&WarpStepInput {
        actor_id: 31,
        clip_time_ms: 0,
        delta_ms: 100,
        current_pos_mm: [0, 0, 0],
        current_yaw_mdeg: 0,
        raw_root_delta_mm: [0, 0, 0],
        raw_root_yaw_mdeg: 0,
        remaining_authored_delta_mm: [0, 0, 0],
    });
    assert!(out_clamped.in_window);
    assert!(out_clamped.clamped);
    assert_eq!(
        out_clamped.warped_delta_mm,
        [MAX_FALLBACK_STEP_DISPLACEMENT_MM as i64, 0, 0]
    );
}

#[test]
fn extreme_coordinates_and_inverted_scales_never_panic() {
    let mut aligner = MotionWarpTargetAligner::new();
    aligner.begin_warp(
        99,
        WarpWindowSpec {
            window_id: u32::MAX,
            start_ms: 10,
            end_ms: u32::MAX,
            min_scale_bps: u32::MAX,
            max_scale_bps: 0,
            max_yaw_rate_mdeg_per_sec: u32::MAX,
            warp_translation: true,
            warp_rotation: true,
        },
        WarpTargetAnchor {
            position_mm: [i64::MAX, i64::MIN, i64::MAX],
            yaw_mdeg: i32::MAX,
            stop_offset_mm: u32::MAX,
        },
    );

    let out = aligner.evaluate_step(&WarpStepInput {
        actor_id: 99,
        clip_time_ms: 10,
        delta_ms: u32::MAX,
        current_pos_mm: [i64::MIN, i64::MAX, i64::MIN],
        current_yaw_mdeg: i32::MIN,
        raw_root_delta_mm: [i64::MAX, i64::MIN, 0],
        raw_root_yaw_mdeg: i32::MIN,
        remaining_authored_delta_mm: [i64::MAX, i64::MIN, i64::MAX],
    });
    assert!(out.in_window);
}

#[test]
fn multi_actor_state_hash_determinism_and_pie_zero_residue() {
    let baseline = MotionWarpTargetAligner::new();
    let baseline_hash = baseline.state_hash();
    assert_eq!(
        MOTION_WARP_HASH_DOMAIN,
        b"unbound.animation.motion_warp_target_aligner.v1"
    );

    let mut aligner_a = MotionWarpTargetAligner::new();
    let mut aligner_b = MotionWarpTargetAligner::new();

    aligner_a.begin_warp(
        1,
        default_window(0, 500),
        WarpTargetAnchor {
            position_mm: [1_000, 0, 500],
            yaw_mdeg: 45_000,
            stop_offset_mm: 100,
        },
    );
    aligner_a.begin_warp(
        2,
        default_window(50, 450),
        WarpTargetAnchor {
            position_mm: [-500, 0, 1_500],
            yaw_mdeg: -120_000,
            stop_offset_mm: 0,
        },
    );

    aligner_b.begin_warp(
        2,
        default_window(50, 450),
        WarpTargetAnchor {
            position_mm: [-500, 0, 1_500],
            yaw_mdeg: -120_000,
            stop_offset_mm: 0,
        },
    );
    aligner_b.begin_warp(
        1,
        default_window(0, 500),
        WarpTargetAnchor {
            position_mm: [1_000, 0, 500],
            yaw_mdeg: 45_000,
            stop_offset_mm: 100,
        },
    );

    assert_eq!(aligner_a.state_hash(), aligner_b.state_hash());
    assert_ne!(aligner_a.state_hash(), baseline_hash);
    assert_eq!(aligner_a.active_actor_count(), 2);

    aligner_a.capture_pie_snapshot();
    let pre_pie_hash = aligner_a.state_hash();

    let step_in = WarpStepInput {
        actor_id: 1,
        clip_time_ms: 100,
        delta_ms: 50,
        current_pos_mm: [0, 0, 0],
        current_yaw_mdeg: 0,
        raw_root_delta_mm: [100, 0, 0],
        raw_root_yaw_mdeg: 0,
        remaining_authored_delta_mm: [500, 0, 0],
    };
    let out_a = aligner_a.evaluate_step(&step_in);
    let out_b = aligner_b.evaluate_step(&step_in);
    assert_eq!(out_a, out_b);
    assert_eq!(aligner_a.state_hash(), aligner_b.state_hash());
    assert_ne!(aligner_a.state_hash(), pre_pie_hash);

    aligner_a.restore_pie_snapshot();
    assert_eq!(aligner_a.state_hash(), pre_pie_hash);

    assert!(aligner_a.cancel_warp(2));
    assert!(!aligner_a.cancel_warp(2));
    assert_eq!(aligner_a.active_actor_count(), 1);
    assert!(!aligner_a.update_target(
        2,
        WarpTargetAnchor {
            position_mm: [0, 0, 0],
            yaw_mdeg: 0,
            stop_offset_mm: 0,
        },
    ));

    aligner_a.reset_for_pie();
    assert_eq!(aligner_a.active_actor_count(), 0);
    assert_eq!(aligner_a.state_hash(), baseline_hash);

    aligner_b.reset_pie_state();
    assert_eq!(aligner_b.state_hash(), baseline_hash);
    assert_eq!(aligner_b.participant_name(), "motion_warp_target_aligner");
    assert_eq!(
        aligner_b.evaluate_step(&step_in).applied_scale_bps,
        MOTION_WARP_BPS_SCALE
    );
}
