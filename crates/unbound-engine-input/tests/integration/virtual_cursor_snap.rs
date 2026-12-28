use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    CardinalDir, CursorInputSample, SnapTargetId, SnapTargetRect, VIRTUAL_CURSOR_SNAP_HASH_DOMAIN,
    VirtualCursorConfig, VirtualCursorSnapRouter, evaluate_radial_stick_response,
};

#[test]
fn radial_deadzone_and_power_curve_preserve_direction_and_bounds() {
    // Inside inner deadzone -> exact zero.
    assert_eq!(
        evaluate_radial_stick_response([0.1, -0.1], 0.2, 0.9, 2.0),
        [0.0, 0.0]
    );

    // Midpoint remapping with quadratic response curve: t = 0.5 -> t^2 = 0.25.
    let mid = evaluate_radial_stick_response([0.55, 0.0], 0.2, 0.9, 2.0);
    assert!((mid[0] - 0.25).abs() < 1e-5, "unexpected mid: {mid:?}");
    assert_eq!(mid[1], 0.0);

    // Diagonal input preserves 45-degree unit direction without axis distortion.
    let diag_mag = 0.55_f32;
    let diag_comp = diag_mag / 2.0_f32.sqrt();
    let diag = evaluate_radial_stick_response([diag_comp, diag_comp], 0.2, 0.9, 2.0);
    assert!((diag[0] - diag[1]).abs() < 1e-5);
    let out_mag = (diag[0] * diag[0] + diag[1] * diag[1]).sqrt();
    assert!((out_mag - 0.25).abs() < 1e-5);

    // Beyond outer deadzone saturates to unit circle.
    let saturated = evaluate_radial_stick_response([1.0, 1.0], 0.2, 0.9, 2.0);
    let sat_mag = (saturated[0] * saturated[0] + saturated[1] * saturated[1]).sqrt();
    assert!((sat_mag - 1.0).abs() < 1e-5);
}

#[test]
fn magnetic_snap_slowdown_pull_and_priority_tie_breaking() {
    let config = VirtualCursorConfig {
        viewport_size: [1000.0, 1000.0],
        inner_deadzone: 0.1,
        outer_deadzone: 1.0,
        response_exponent: 1.0,
        max_speed_px_per_sec: 400.0,
        snap_radius_px: 60.0,
        snap_slowdown_factor: 0.25,
        magnet_pull_strength: 10.0,
        dpad_cone_half_angle_deg: 45.0,
    };

    // Priority tie-breaking: (priority DESC, dist ASC, id ASC).
    let mut router = VirtualCursorSnapRouter::new(config);
    router.set_position([500.0, 500.0]);
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(20),
        [520.0, 480.0],
        [560.0, 520.0],
        1,
        true,
    ));
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(10),
        [440.0, 480.0],
        [480.0, 520.0],
        1,
        true,
    ));
    // Equal priority and equal distance (20 px) -> lower SnapTargetId(10) wins.
    let out = router.step(CursorInputSample {
        stick: [0.0, 0.0],
        dpad_dir: None,
        dt_sec: 0.016,
    });
    assert_eq!(out.snapped_target, Some(SnapTargetId(10)));
    assert!(out.in_snap_slowdown_zone);
    // Magnet pulls cursor toward SnapTargetId(10) center at x=460.
    assert!(out.position[0] < 500.0);

    // Higher priority target further away (still within snap_radius_px) wins over closer lower-priority target.
    router.set_position([500.0, 500.0]);
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(30),
        [540.0, 480.0],
        [580.0, 520.0],
        5,
        true,
    ));
    let out_prio = router.step(CursorInputSample {
        stick: [0.0, 0.0],
        dpad_dir: None,
        dt_sec: 0.016,
    });
    assert_eq!(out_prio.snapped_target, Some(SnapTargetId(30)));
    assert!(out_prio.position[0] > 500.0);

    // Slowdown comparison: moving inside snap zone moves slower than free space.
    let mut free_router = VirtualCursorSnapRouter::new(config);
    free_router.set_position([100.0, 100.0]);
    let free_out = free_router.step(CursorInputSample {
        stick: [1.0, 0.0],
        dpad_dir: None,
        dt_sec: 0.05,
    });
    assert!(!free_out.in_snap_slowdown_zone);

    let mut snapped_router = VirtualCursorSnapRouter::new(config);
    snapped_router.set_position([100.0, 100.0]);
    snapped_router.upsert_target(SnapTargetRect::new(
        SnapTargetId(1),
        [80.0, 80.0],
        [120.0, 120.0],
        0,
        true,
    ));
    let snap_out = snapped_router.step(CursorInputSample {
        stick: [1.0, 0.0],
        dpad_dir: None,
        dt_sec: 0.05,
    });
    assert!(snap_out.in_snap_slowdown_zone);
    let free_dx = free_out.position[0] - 100.0;
    let snap_dx = snap_out.position[0] - 100.0;
    assert!(
        snap_dx < free_dx * 0.5,
        "expected slowdown: snap_dx={snap_dx}, free_dx={free_dx}"
    );
}

#[test]
fn dpad_cone_jump_selects_weighted_nearest_and_skips_disabled_or_outside_cone() {
    let config = VirtualCursorConfig {
        viewport_size: [1920.0, 1080.0],
        dpad_cone_half_angle_deg: 35.0,
        ..VirtualCursorConfig::default()
    };
    let mut router = VirtualCursorSnapRouter::new(config);
    router.set_position([200.0, 500.0]);

    // Target 1: disabled, directly right and closest -> must be skipped.
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(1),
        [280.0, 480.0],
        [320.0, 520.0],
        10,
        false,
    ));
    // Target 2: outside 35-deg cone (dx=100, dy=200 => ~63 deg) -> must be skipped.
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(2),
        [280.0, 680.0],
        [320.0, 720.0],
        10,
        true,
    ));
    // Target 3: inside cone, slight lateral offset (dx=180, dy=80 => weighted = 180 + 2*80 = 340).
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(3),
        [360.0, 560.0],
        [400.0, 600.0],
        0,
        true,
    ));
    // Target 4: inside cone, aligned on axis (dx=240, dy=0 => weighted = 240) -> wins over Target 3.
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(4),
        [420.0, 480.0],
        [460.0, 520.0],
        0,
        true,
    ));

    let out = router.step(CursorInputSample {
        stick: [0.0, 0.0],
        dpad_dir: Some(CardinalDir::Right),
        dt_sec: 0.016,
    });
    assert!(out.dpad_jumped);
    assert_eq!(out.snapped_target, Some(SnapTargetId(4)));
    assert_eq!(out.position, [440.0, 500.0]);
    assert_eq!(out.velocity, [0.0, 0.0]);
}

#[test]
fn boundary_zero_panic_for_zero_viewport_inverted_rects_degenerate_deadzone_and_nan_inputs() {
    let degenerate_cfg = VirtualCursorConfig {
        viewport_size: [0.0, -50.0],
        inner_deadzone: 0.9,
        outer_deadzone: 0.2,
        response_exponent: f32::NAN,
        max_speed_px_per_sec: f32::INFINITY,
        snap_radius_px: -10.0,
        snap_slowdown_factor: f32::NEG_INFINITY,
        magnet_pull_strength: f32::NAN,
        dpad_cone_half_angle_deg: 200.0,
    };

    let mut router = VirtualCursorSnapRouter::new(degenerate_cfg);
    assert_eq!(router.position(), [0.0, 0.0]);

    // Inverted rectangle (min > max) and NaN bounds normalize without panic.
    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(1),
        [300.0, 200.0],
        [100.0, 50.0],
        0,
        true,
    ));
    let stored = router.target(SnapTargetId(1)).copied();
    assert_eq!(
        stored,
        Some(SnapTargetRect {
            id: SnapTargetId(1),
            min: [100.0, 50.0],
            max: [300.0, 200.0],
            priority: 0,
            enabled: true,
        })
    );

    router.upsert_target(SnapTargetRect::new(
        SnapTargetId(2),
        [f32::NAN, f32::INFINITY],
        [f32::NEG_INFINITY, -0.0],
        -3,
        true,
    ));

    // NaN / Inf stick and negative / zero dt must never panic or poison cursor coordinates.
    let bad_samples = [
        CursorInputSample {
            stick: [f32::NAN, 1.0],
            dpad_dir: None,
            dt_sec: 0.016,
        },
        CursorInputSample {
            stick: [f32::INFINITY, f32::NEG_INFINITY],
            dpad_dir: Some(CardinalDir::Up),
            dt_sec: -1.0,
        },
        CursorInputSample {
            stick: [0.5, 0.5],
            dpad_dir: None,
            dt_sec: 0.0,
        },
        CursorInputSample {
            stick: [-0.0, -0.0],
            dpad_dir: Some(CardinalDir::Down),
            dt_sec: f32::NAN,
        },
    ];

    for sample in bad_samples {
        let out = router.step(sample);
        assert!(out.position[0].is_finite() && out.position[1].is_finite());
        assert!(out.velocity[0].is_finite() && out.velocity[1].is_finite());
        assert_eq!(out.position, [0.0, 0.0]);
    }

    // Empty target set with D-Pad jump does not panic.
    router.clear_targets();
    let empty_out = router.step(CursorInputSample {
        stick: [0.0, 0.0],
        dpad_dir: Some(CardinalDir::Left),
        dt_sec: 0.016,
    });
    assert!(!empty_out.dpad_jumped);
    assert_eq!(empty_out.snapped_target, None);
}

#[test]
fn deterministic_replay_bit_exact_state_hash_and_pie_zero_residue() {
    assert_eq!(
        VIRTUAL_CURSOR_SNAP_HASH_DOMAIN,
        "unbound.input.virtual_cursor_snap.v1"
    );

    let config = VirtualCursorConfig::default();
    let mut router_a = VirtualCursorSnapRouter::new(config);
    let mut router_b = VirtualCursorSnapRouter::new(config);
    let initial_hash = router_a.state_hash();
    assert_eq!(initial_hash, router_b.state_hash());

    router_a.capture_pie_snapshot();

    let targets = [
        SnapTargetRect::new(SnapTargetId(1), [900.0, 500.0], [1020.0, 580.0], 2, true),
        SnapTargetRect::new(SnapTargetId(2), [1200.0, 500.0], [1320.0, 580.0], 1, true),
        SnapTargetRect::new(SnapTargetId(3), [1200.0, 700.0], [1320.0, 780.0], 3, true),
    ];
    for t in targets {
        router_a.upsert_target(t);
        router_b.upsert_target(t);
    }

    let script = [
        CursorInputSample {
            stick: [0.6, -0.2],
            dpad_dir: None,
            dt_sec: 0.016,
        },
        CursorInputSample {
            stick: [0.85, 0.1],
            dpad_dir: None,
            dt_sec: 0.016,
        },
        CursorInputSample {
            stick: [0.0, 0.0],
            dpad_dir: Some(CardinalDir::Right),
            dt_sec: 0.016,
        },
        CursorInputSample {
            stick: [0.0, 0.0],
            dpad_dir: Some(CardinalDir::Down),
            dt_sec: 0.016,
        },
        CursorInputSample {
            stick: [-0.4, 0.3],
            dpad_dir: None,
            dt_sec: 0.032,
        },
    ];

    for sample in script {
        let out_a = router_a.step(sample);
        let out_b = router_b.step(sample);
        assert_eq!(out_a, out_b);
        assert_eq!(router_a.state_hash(), router_b.state_hash());
    }

    assert_ne!(router_a.state_hash(), initial_hash);

    // PIE reset must restore bit-exact initial state hash with zero residual targets or velocity.
    router_a.reset_pie_state();
    assert_eq!(router_a.target_count(), 0);
    assert_eq!(router_a.velocity(), [0.0, 0.0]);
    assert_eq!(router_a.snapped_target(), None);
    assert_eq!(router_a.frame_index(), 0);
    assert_eq!(router_a.position(), [960.0, 540.0]);
    assert_eq!(router_a.state_hash(), initial_hash);

    // Mutate again, then restore_pie_snapshot must also yield zero residue.
    router_a.upsert_target(targets[0]);
    let _ = router_a.step(script[0]);
    assert_ne!(router_a.state_hash(), initial_hash);

    router_a.restore_pie_snapshot();
    assert_eq!(router_a.state_hash(), initial_hash);
    assert_eq!(
        <VirtualCursorSnapRouter as PieParticipant>::state_hash(&router_a),
        initial_hash
    );
}
