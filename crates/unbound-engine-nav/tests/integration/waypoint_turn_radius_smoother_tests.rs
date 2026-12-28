use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    CornerSmoothMode, NavAgentId, NavPointMm, TurnSmootherConfig, WaypointTurnRadiusSmoother,
};

fn default_smoother_config() -> TurnSmootherConfig {
    TurnSmootherConfig {
        min_turn_radius_mm: 1_000,
        max_corner_subdivisions: 4,
        corridor_clearance_mm: 500,
        min_segment_len_mm: 100,
        max_output_points: 128,
    }
}

#[test]
fn empty_single_and_two_point_paths_preserve_endpoints_and_deduplicate() {
    let mut smoother = WaypointTurnRadiusSmoother::new(default_smoother_config());

    let empty = smoother.smooth_path(NavAgentId(1), &[]);
    assert!(empty.points.is_empty());
    assert_eq!(empty.smoothed_corners, 0);
    assert_eq!(empty.fallback_corners, 0);
    assert_eq!(empty.total_length_mm, 0);

    let single = smoother.smooth_path(
        NavAgentId(2),
        &[NavPointMm::new(500, -250), NavPointMm::new(500, -250)],
    );
    assert_eq!(single.points, vec![NavPointMm::new(500, -250)]);
    assert_eq!(single.smoothed_corners, 0);
    assert_eq!(single.fallback_corners, 0);
    assert_eq!(single.total_length_mm, 0);

    let two = smoother.smooth_path(
        NavAgentId(3),
        &[
            NavPointMm::new(0, 0),
            NavPointMm::new(0, 0),
            NavPointMm::new(3_000, 4_000),
            NavPointMm::new(3_000, 4_000),
        ],
    );
    assert_eq!(
        two.points,
        vec![NavPointMm::new(0, 0), NavPointMm::new(3_000, 4_000)]
    );
    assert_eq!(two.smoothed_corners, 0);
    assert_eq!(two.fallback_corners, 0);
    assert_eq!(two.total_length_mm, 5_000);
}

#[test]
fn right_angle_corner_smooths_with_quadratic_bevel_and_preserves_endpoints() {
    let mut smoother = WaypointTurnRadiusSmoother::new(default_smoother_config());
    let raw = [
        NavPointMm::new(0, 0),
        NavPointMm::new(4_000, 0),
        NavPointMm::new(4_000, 4_000),
    ];

    assert_eq!(
        smoother.classify_corner(raw[0], raw[1], raw[2]),
        CornerSmoothMode::QuadraticBevel
    );

    let res = smoother.smooth_path(NavAgentId(10), &raw);
    assert_eq!(res.points.first().copied(), Some(raw[0]));
    assert_eq!(res.points.last().copied(), Some(raw[2]));
    assert_eq!(res.smoothed_corners, 1);
    assert_eq!(res.fallback_corners, 0);
    assert!(res.points.len() > raw.len());
    assert!(res.total_length_mm < 8_000);
    assert!(res.total_length_mm > 5_600);

    for pt in &res.points {
        assert!(pt.x_mm >= 0 && pt.x_mm <= 4_000);
        assert!(pt.z_mm >= 0 && pt.z_mm <= 4_000);
    }

    assert_eq!(smoother.last_result(NavAgentId(10)), Some(&res));
    assert_eq!(smoother.agent_count(), 1);
    assert!(smoother.remove_agent(NavAgentId(10)));
    assert!(!smoother.remove_agent(NavAgentId(10)));
    assert_eq!(smoother.last_result(NavAgentId(10)), None);
}

#[test]
fn corridor_clearance_shrinks_bevel_or_falls_back_deterministically() {
    let raw = [
        NavPointMm::new(0, 0),
        NavPointMm::new(5_000, 0),
        NavPointMm::new(5_000, 5_000),
    ];

    let tight_shrink_cfg = TurnSmootherConfig {
        min_turn_radius_mm: 2_000,
        max_corner_subdivisions: 4,
        corridor_clearance_mm: 200,
        min_segment_len_mm: 100,
        max_output_points: 128,
    };
    let mut shrink_smoother = WaypointTurnRadiusSmoother::new(tight_shrink_cfg);
    let shrunk = shrink_smoother.smooth_path(NavAgentId(21), &raw);
    assert_eq!(shrunk.smoothed_corners, 1);
    assert_eq!(shrunk.fallback_corners, 0);
    assert_eq!(shrunk.points.first().copied(), Some(raw[0]));
    assert_eq!(shrunk.points.last().copied(), Some(raw[2]));
    let mid_pt = shrunk.points[shrunk.points.len() / 2];
    let mid_dx = (mid_pt.x_mm - raw[1].x_mm).unsigned_abs();
    let mid_dz = (mid_pt.z_mm - raw[1].z_mm).unsigned_abs();
    let mid_dist_sq =
        u128::from(mid_dx) * u128::from(mid_dx) + u128::from(mid_dz) * u128::from(mid_dz);
    assert!(
        mid_dist_sq <= 200_u128 * 200_u128,
        "bevel midpoint {mid_pt:?} exceeded corridor clearance 200mm around {:?}",
        raw[1]
    );
    for pt in &shrunk.points {
        let dist_to_incoming = pt.z_mm.unsigned_abs();
        let dist_to_outgoing = (5_000 - pt.x_mm).unsigned_abs();
        let dist_to_polyline = dist_to_incoming.min(dist_to_outgoing);
        assert!(
            dist_to_polyline <= 200,
            "bevel point {pt:?} exceeded corridor clearance from original polyline"
        );
    }

    let ultra_narrow_cfg = TurnSmootherConfig {
        min_turn_radius_mm: 2_000,
        max_corner_subdivisions: 4,
        corridor_clearance_mm: 10,
        min_segment_len_mm: 200,
        max_output_points: 128,
    };
    let mut fallback_smoother = WaypointTurnRadiusSmoother::new(ultra_narrow_cfg);
    assert_eq!(
        fallback_smoother.classify_corner(raw[0], raw[1], raw[2]),
        CornerSmoothMode::FallbackOriginal
    );
    let fallback = fallback_smoother.smooth_path(NavAgentId(22), &raw);
    assert_eq!(fallback.smoothed_corners, 0);
    assert_eq!(fallback.fallback_corners, 1);
    assert_eq!(fallback.points, raw.to_vec());
    assert_eq!(fallback.total_length_mm, 10_000);

    let zero_clearance_cfg = TurnSmootherConfig {
        corridor_clearance_mm: 0,
        ..default_smoother_config()
    };
    let mut zero_clearance = WaypointTurnRadiusSmoother::new(zero_clearance_cfg);
    let zero_res = zero_clearance.smooth_path(NavAgentId(23), &raw);
    assert_eq!(zero_res.smoothed_corners, 0);
    assert_eq!(zero_res.fallback_corners, 1);
    assert_eq!(zero_res.points, raw.to_vec());
}

#[test]
fn collinear_and_hairpin_corners_follow_expected_modes() {
    let mut smoother = WaypointTurnRadiusSmoother::new(default_smoother_config());

    let straight = [
        NavPointMm::new(0, 0),
        NavPointMm::new(2_000, 0),
        NavPointMm::new(4_000, 0),
    ];
    assert_eq!(
        smoother.classify_corner(straight[0], straight[1], straight[2]),
        CornerSmoothMode::DirectKeep
    );
    let straight_res = smoother.smooth_path(NavAgentId(30), &straight);
    assert_eq!(straight_res.smoothed_corners, 0);
    assert_eq!(straight_res.fallback_corners, 0);
    assert_eq!(straight_res.total_length_mm, 4_000);

    let hairpin = [
        NavPointMm::new(0, 0),
        NavPointMm::new(3_000, 0),
        NavPointMm::new(500, 0),
    ];
    assert_eq!(
        smoother.classify_corner(hairpin[0], hairpin[1], hairpin[2]),
        CornerSmoothMode::FallbackOriginal
    );
    let hairpin_res = smoother.smooth_path(NavAgentId(31), &hairpin);
    assert_eq!(hairpin_res.smoothed_corners, 0);
    assert_eq!(hairpin_res.fallback_corners, 1);
    assert_eq!(hairpin_res.points, hairpin.to_vec());
    assert_eq!(hairpin_res.total_length_mm, 5_500);
}

#[test]
fn degenerate_configs_extreme_coordinates_and_output_cap_never_panic() {
    let raw = [
        NavPointMm::new(0, 0),
        NavPointMm::new(3_000, 0),
        NavPointMm::new(3_000, 3_000),
        NavPointMm::new(6_000, 3_000),
        NavPointMm::new(6_000, 6_000),
    ];

    let zero_subdiv = TurnSmootherConfig {
        max_corner_subdivisions: 0,
        ..default_smoother_config()
    };
    let mut s_subdiv = WaypointTurnRadiusSmoother::new(zero_subdiv);
    let r_subdiv = s_subdiv.smooth_path(NavAgentId(40), &raw);
    assert_eq!(r_subdiv.points, raw.to_vec());
    assert_eq!(r_subdiv.smoothed_corners, 0);

    let zero_radius = TurnSmootherConfig {
        min_turn_radius_mm: 0,
        ..default_smoother_config()
    };
    let mut s_radius = WaypointTurnRadiusSmoother::new(zero_radius);
    let r_radius = s_radius.smooth_path(NavAgentId(41), &raw);
    assert_eq!(r_radius.points, raw.to_vec());
    assert_eq!(r_radius.smoothed_corners, 0);

    let tiny_cap = TurnSmootherConfig {
        max_output_points: 1,
        ..default_smoother_config()
    };
    let mut s_cap = WaypointTurnRadiusSmoother::new(tiny_cap);
    let r_cap = s_cap.smooth_path(NavAgentId(42), &raw);
    assert_eq!(r_cap.points.len(), 2);
    assert_eq!(r_cap.points.first().copied(), Some(raw[0]));
    assert_eq!(r_cap.points.last().copied(), Some(raw[4]));

    let bounded_cap = TurnSmootherConfig {
        max_output_points: 6,
        ..default_smoother_config()
    };
    let mut s_bounded = WaypointTurnRadiusSmoother::new(bounded_cap);
    let r_bounded = s_bounded.smooth_path(NavAgentId(43), &raw);
    assert!(r_bounded.points.len() <= 6);
    assert_eq!(r_bounded.points.first().copied(), Some(raw[0]));
    assert_eq!(r_bounded.points.last().copied(), Some(raw[4]));

    let big = i64::MAX / 4;
    let extreme_raw = [
        NavPointMm::new(-big, 0),
        NavPointMm::new(0, 0),
        NavPointMm::new(0, big),
    ];
    let mut s_extreme = WaypointTurnRadiusSmoother::new(default_smoother_config());
    let r_extreme = s_extreme.smooth_path(NavAgentId(44), &extreme_raw);
    assert_eq!(r_extreme.points.first().copied(), Some(extreme_raw[0]));
    assert_eq!(r_extreme.points.last().copied(), Some(extreme_raw[2]));
    assert_eq!(r_extreme.smoothed_corners, 1);
    assert!(r_extreme.total_length_mm > 0);
}

#[test]
fn order_independent_determinism_and_pie_reset_zero_residue() {
    let cfg = default_smoother_config();
    let path_a = [
        NavPointMm::new(0, 0),
        NavPointMm::new(4_000, 0),
        NavPointMm::new(4_000, 4_000),
    ];
    let path_b = [
        NavPointMm::new(1_000, 1_000),
        NavPointMm::new(1_000, 6_000),
        NavPointMm::new(6_000, 6_000),
        NavPointMm::new(6_000, 10_000),
    ];

    let mut smoother_ab = WaypointTurnRadiusSmoother::new(cfg);
    let mut smoother_ba = WaypointTurnRadiusSmoother::new(cfg);
    let fresh_hash = smoother_ab.state_hash();

    let res_a1 = smoother_ab.smooth_path(NavAgentId(100), &path_a);
    let res_b1 = smoother_ab.smooth_path(NavAgentId(200), &path_b);

    let res_b2 = smoother_ba.smooth_path(NavAgentId(200), &path_b);
    let res_a2 = smoother_ba.smooth_path(NavAgentId(100), &path_a);

    assert_eq!(res_a1, res_a2);
    assert_eq!(res_b1, res_b2);
    assert_eq!(smoother_ab.state_hash(), smoother_ba.state_hash());
    assert_ne!(smoother_ab.state_hash(), fresh_hash);

    smoother_ab.capture_pie_snapshot();
    let snapshot_hash = smoother_ab.state_hash();
    smoother_ab.smooth_path(NavAgentId(300), &path_a);
    assert_ne!(smoother_ab.state_hash(), snapshot_hash);

    smoother_ab.reset_for_pie();
    assert_eq!(smoother_ab.agent_count(), 0);
    assert_eq!(smoother_ab.state_hash(), fresh_hash);

    smoother_ab.restore_pie_snapshot();
    assert_eq!(smoother_ab.agent_count(), 2);
    assert_eq!(smoother_ab.state_hash(), snapshot_hash);

    smoother_ab.reset_pie_state();
    assert_eq!(smoother_ab.agent_count(), 0);
    assert_eq!(smoother_ab.state_hash(), fresh_hash);
}

#[test]
fn short_segment_triggers_fallback_and_multi_corner_s_curve_stays_monotonic() {
    let cfg = TurnSmootherConfig {
        min_turn_radius_mm: 800,
        max_corner_subdivisions: 4,
        corridor_clearance_mm: 400,
        min_segment_len_mm: 500,
        max_output_points: 128,
    };
    let mut smoother = WaypointTurnRadiusSmoother::new(cfg);
    assert_eq!(smoother.config(), cfg);

    let short_leg_path = [
        NavPointMm::new(0, 0),
        NavPointMm::new(200, 0),
        NavPointMm::new(200, 2_000),
    ];
    assert_eq!(
        smoother.classify_corner(short_leg_path[0], short_leg_path[1], short_leg_path[2]),
        CornerSmoothMode::FallbackOriginal
    );
    let short_res = smoother.smooth_path(NavAgentId(500), &short_leg_path);
    assert_eq!(short_res.smoothed_corners, 0);
    assert_eq!(short_res.fallback_corners, 1);
    assert_eq!(short_res.points, short_leg_path.to_vec());
    assert_eq!(short_res.total_length_mm, 2_200);

    let s_curve = [
        NavPointMm::new(0, 0),
        NavPointMm::new(2_000, 0),
        NavPointMm::new(2_000, 2_000),
        NavPointMm::new(4_000, 2_000),
        NavPointMm::new(4_000, 0),
    ];
    let s_res = smoother.smooth_path(NavAgentId(501), &s_curve);
    assert_eq!(s_res.smoothed_corners, 3);
    assert_eq!(s_res.fallback_corners, 0);
    assert_eq!(s_res.points.first().copied(), Some(s_curve[0]));
    assert_eq!(s_res.points.last().copied(), Some(s_curve[4]));
    assert!(s_res.total_length_mm < 8_000);
    for pair in s_res.points.windows(2) {
        assert_ne!(pair[0], pair[1]);
        assert!(pair[1].x_mm >= pair[0].x_mm);
    }
}
