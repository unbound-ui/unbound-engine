use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    HUD_OFFSCREEN_WAYPOINT_PROJECTOR_PIE_PARTICIPANT_NAME, HudOffscreenWaypointProjector,
    OFFSCREEN_DIRECTION_BPS_SCALE, OffscreenProjectorConfig, ProjectedWaypointIndicator,
    ScreenEdge, WaypointId, WaypointScreenSample,
};

fn assert_on_safe_boundary(
    indicator: &ProjectedWaypointIndicator,
    config: OffscreenProjectorConfig,
) {
    let min_x = if u64::from(config.safe_margin_px) * 2 >= u64::from(config.viewport_width_px) {
        (config.viewport_width_px / 2) as i32
    } else {
        config.safe_margin_px as i32
    };
    let max_x = if u64::from(config.safe_margin_px) * 2 >= u64::from(config.viewport_width_px) {
        (config.viewport_width_px / 2) as i32
    } else {
        (config.viewport_width_px - config.safe_margin_px) as i32
    };
    let min_y = if u64::from(config.safe_margin_px) * 2 >= u64::from(config.viewport_height_px) {
        (config.viewport_height_px / 2) as i32
    } else {
        config.safe_margin_px as i32
    };
    let max_y = if u64::from(config.safe_margin_px) * 2 >= u64::from(config.viewport_height_px) {
        (config.viewport_height_px / 2) as i32
    } else {
        (config.viewport_height_px - config.safe_margin_px) as i32
    };

    assert!(indicator.screen_x_px >= min_x && indicator.screen_x_px <= max_x);
    assert!(indicator.screen_y_px >= min_y && indicator.screen_y_px <= max_y);

    match indicator.edge {
        ScreenEdge::Left => assert_eq!(indicator.screen_x_px, min_x),
        ScreenEdge::Right => assert_eq!(indicator.screen_x_px, max_x),
        ScreenEdge::Top => assert_eq!(indicator.screen_y_px, min_y),
        ScreenEdge::Bottom => assert_eq!(indicator.screen_y_px, max_y),
        ScreenEdge::OnScreen => {}
    }
}

#[test]
fn projects_cardinal_offscreen_and_onscreen_waypoints_onto_safe_box() {
    let config = OffscreenProjectorConfig::new(1920, 1080, 50, 20, 16);
    let mut projector = HudOffscreenWaypointProjector::new(config);

    let samples = [
        WaypointScreenSample::new(WaypointId(1), -500, 540, false, 10_000, 100),
        WaypointScreenSample::new(WaypointId(2), 2500, 540, false, 10_000, 90),
        WaypointScreenSample::new(WaypointId(3), 960, -400, false, 10_000, 80),
        WaypointScreenSample::new(WaypointId(4), 960, 1800, false, 10_000, 70),
        WaypointScreenSample::new(WaypointId(5), 900, 500, false, 5_000, 60),
    ];

    let out = projector.project_batch(&samples);
    assert_eq!(out.len(), 5);
    assert_eq!(projector.last_indicators(), out.as_slice());

    assert_eq!(out[0].primary_id, WaypointId(1));
    assert_eq!(out[0].edge, ScreenEdge::Left);
    assert_eq!((out[0].screen_x_px, out[0].screen_y_px), (50, 540));
    assert_eq!((out[0].dir_x_bps, out[0].dir_y_bps), (-10_000, 0));

    assert_eq!(out[1].primary_id, WaypointId(2));
    assert_eq!(out[1].edge, ScreenEdge::Right);
    assert_eq!((out[1].screen_x_px, out[1].screen_y_px), (1870, 540));
    assert_eq!((out[1].dir_x_bps, out[1].dir_y_bps), (10_000, 0));

    assert_eq!(out[2].primary_id, WaypointId(3));
    assert_eq!(out[2].edge, ScreenEdge::Top);
    assert_eq!((out[2].screen_x_px, out[2].screen_y_px), (960, 50));
    assert_eq!((out[2].dir_x_bps, out[2].dir_y_bps), (0, -10_000));

    assert_eq!(out[3].primary_id, WaypointId(4));
    assert_eq!(out[3].edge, ScreenEdge::Bottom);
    assert_eq!((out[3].screen_x_px, out[3].screen_y_px), (960, 1030));
    assert_eq!((out[3].dir_x_bps, out[3].dir_y_bps), (0, 10_000));

    assert_eq!(out[4].primary_id, WaypointId(5));
    assert_eq!(out[4].edge, ScreenEdge::OnScreen);
    assert_eq!((out[4].screen_x_px, out[4].screen_y_px), (900, 500));

    for item in &out {
        assert_on_safe_boundary(item, config);
    }
}

#[test]
fn behind_camera_flips_direction_and_center_maps_to_bottom_midpoint() {
    let config = OffscreenProjectorConfig::new(1000, 800, 40, 10, 8);
    let mut projector = HudOffscreenWaypointProjector::new(config);

    // Sample 10 is projected above center, but behind camera -> must flip to Bottom edge.
    // Sample 11 is projected to the right of center, but behind camera -> must flip to Left edge.
    // Sample 12 is exactly at viewport center and behind camera -> deterministic Bottom midpoint.
    let samples = [
        WaypointScreenSample::new(WaypointId(10), 500, 100, true, 8_000, 50),
        WaypointScreenSample::new(WaypointId(11), 800, 400, true, 9_000, 40),
        WaypointScreenSample::new(WaypointId(12), 500, 400, true, 7_000, 30),
    ];

    let out = projector.project_batch(&samples);
    assert_eq!(out.len(), 2);

    // Sample 10 and 12 both land on Bottom edge at x=500 -> clustered together!
    assert_eq!(out[0].primary_id, WaypointId(10));
    assert_eq!(out[0].clustered_ids, vec![WaypointId(10), WaypointId(12)]);
    assert_eq!(out[0].edge, ScreenEdge::Bottom);
    assert_eq!((out[0].screen_x_px, out[0].screen_y_px), (500, 760));
    assert_eq!(
        (out[0].dir_x_bps, out[0].dir_y_bps),
        (0, OFFSCREEN_DIRECTION_BPS_SCALE)
    );
    assert_eq!(out[0].min_distance_mm, 7_000);

    // Sample 11 flipped to Left edge at y=400.
    assert_eq!(out[1].primary_id, WaypointId(11));
    assert_eq!(out[1].edge, ScreenEdge::Left);
    assert_eq!((out[1].screen_x_px, out[1].screen_y_px), (40, 400));
    assert_eq!(
        (out[1].dir_x_bps, out[1].dir_y_bps),
        (-OFFSCREEN_DIRECTION_BPS_SCALE, 0)
    );

    // Verify isolated center + behind_camera directly.
    let single = projector.project_batch(&[WaypointScreenSample::new(
        WaypointId(99),
        500,
        400,
        true,
        1_234,
        1,
    )]);
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].edge, ScreenEdge::Bottom);
    assert_eq!((single[0].screen_x_px, single[0].screen_y_px), (500, 760));
    assert_eq!(
        (single[0].dir_x_bps, single[0].dir_y_bps),
        (0, OFFSCREEN_DIRECTION_BPS_SCALE)
    );
}

#[test]
fn same_edge_clustering_priority_ordering_and_truncation_are_permutation_invariant() {
    let config = OffscreenProjectorConfig::new(1000, 600, 50, 30, 2);
    let mut p_a = HudOffscreenWaypointProjector::new(config);
    let mut p_b = HudOffscreenWaypointProjector::new(config);

    // Three waypoints on Right edge within spacing <= 30px:
    // id 3: priority 50, dist 4000, y=300
    // id 1: priority 80, dist 5000, y=320  -> primary of cluster A
    // id 2: priority 80, dist 2000, y=345  -> beats id 1 by dist, so id 2 is primary of cluster A!
    // One separate waypoint on Left edge: id 4, priority 70, dist 1000
    // One separate waypoint on Top edge: id 5, priority 90, dist 9000
    let forward = [
        WaypointScreenSample::new(WaypointId(3), 1500, 300, false, 4_000, 50),
        WaypointScreenSample::new(WaypointId(1), 1500, 320, false, 5_000, 80),
        WaypointScreenSample::new(WaypointId(2), 1500, 345, false, 2_000, 80),
        WaypointScreenSample::new(WaypointId(4), -500, 300, false, 1_000, 70),
        WaypointScreenSample::new(WaypointId(5), 500, -500, false, 9_000, 90),
    ];

    let reversed: Vec<WaypointScreenSample> = forward.iter().copied().rev().collect();

    let out_a = p_a.project_batch(&forward);
    let out_b = p_b.project_batch(&reversed);

    assert_eq!(out_a, out_b);
    assert_eq!(p_a.state_hash(), p_b.state_hash());
    assert_eq!(out_a.len(), 2);

    // Rank 1: id 5 (priority 90)
    assert_eq!(out_a[0].primary_id, WaypointId(5));
    assert_eq!(out_a[0].edge, ScreenEdge::Top);
    assert_eq!(out_a[0].clustered_ids, vec![WaypointId(5)]);

    // Rank 2: Right-edge cluster [2, 1, 3] (priority 80), id 4 (priority 70) truncated by max_visible=2.
    assert_eq!(out_a[1].primary_id, WaypointId(2));
    assert_eq!(out_a[1].edge, ScreenEdge::Right);
    assert_eq!(
        out_a[1].clustered_ids,
        vec![WaypointId(2), WaypointId(1), WaypointId(3)]
    );
    assert_eq!(out_a[1].min_distance_mm, 2_000);
}

#[test]
fn extreme_inputs_never_panic_or_overflow() {
    // 1. Empty samples
    let mut projector = HudOffscreenWaypointProjector::new(OffscreenProjectorConfig::default());
    assert!(projector.project_batch(&[]).is_empty());

    // 2. Zero viewport (both samples resolve to Bottom edge at (0, 0) and cluster together)
    projector.update_config(OffscreenProjectorConfig::new(0, 0, 100, 20, 8));
    let zero_out = projector.project_batch(&[
        WaypointScreenSample::new(WaypointId(1), 100, 200, false, 500, 10),
        WaypointScreenSample::new(WaypointId(2), 0, 0, true, 400, 20),
    ]);
    assert_eq!(zero_out.len(), 1);
    assert_eq!(zero_out[0].primary_id, WaypointId(2));
    assert_eq!(
        zero_out[0].clustered_ids,
        vec![WaypointId(2), WaypointId(1)]
    );
    assert_eq!(zero_out[0].edge, ScreenEdge::Bottom);
    assert_eq!((zero_out[0].screen_x_px, zero_out[0].screen_y_px), (0, 0));

    // 3. Safe margin >= half viewport -> contracts to viewport center without panic
    let tight_cfg = OffscreenProjectorConfig::new(400, 300, 200, 10, 8);
    projector.update_config(tight_cfg);
    let tight_out = projector.project_batch(&[
        WaypointScreenSample::new(WaypointId(1), 1000, 150, false, 100, 10),
        WaypointScreenSample::new(WaypointId(2), 200, -500, false, 100, 9),
    ]);
    assert_eq!(tight_out.len(), 2);
    assert_eq!(
        (tight_out[0].screen_x_px, tight_out[0].screen_y_px),
        (200, 150)
    );
    assert_eq!(tight_out[0].edge, ScreenEdge::Right);
    assert_eq!(
        (tight_out[1].screen_x_px, tight_out[1].screen_y_px),
        (200, 150)
    );
    assert_eq!(tight_out[1].edge, ScreenEdge::Top);

    // 4. Huge coordinates near i64::MAX / 4 and i64::MIN / 4
    let normal_cfg = OffscreenProjectorConfig::new(1920, 1080, 48, 32, 8);
    projector.update_config(normal_cfg);
    let huge_out = projector.project_batch(&[
        WaypointScreenSample::new(WaypointId(10), i64::MAX / 4, i64::MAX / 4, false, 1_000, 5),
        WaypointScreenSample::new(WaypointId(11), i64::MAX / 4, i64::MIN / 4, true, 2_000, 4),
        WaypointScreenSample::new(WaypointId(12), i64::MAX / 4, 540, false, 3_000, 3),
        WaypointScreenSample::new(WaypointId(13), 960, i64::MIN / 4, false, 4_000, 2),
    ]);
    assert_eq!(huge_out.len(), 4);
    for item in &huge_out {
        assert_on_safe_boundary(item, normal_cfg);
        assert!(item.dir_x_bps.abs() <= OFFSCREEN_DIRECTION_BPS_SCALE);
        assert!(item.dir_y_bps.abs() <= OFFSCREEN_DIRECTION_BPS_SCALE);
    }
}

#[test]
fn state_hash_is_domain_isolated_and_pie_reset_leaves_zero_residue() {
    let config = OffscreenProjectorConfig::new(1600, 900, 40, 24, 6);
    let fresh = HudOffscreenWaypointProjector::new(config);
    let mut projector = HudOffscreenWaypointProjector::new(config);

    assert_eq!(
        projector.participant_name(),
        HUD_OFFSCREEN_WAYPOINT_PROJECTOR_PIE_PARTICIPANT_NAME
    );
    assert_eq!(projector.state_hash(), fresh.state_hash());

    projector.capture_pie_snapshot();
    let _ = projector.project_batch(&[
        WaypointScreenSample::new(WaypointId(1), -200, 450, false, 5_000, 10),
        WaypointScreenSample::new(WaypointId(2), 2000, 450, false, 6_000, 20),
    ]);
    let after_batch_hash = projector.state_hash();
    assert_ne!(after_batch_hash, fresh.state_hash());
    assert_eq!(projector.last_indicators().len(), 2);

    projector.reset_for_pie();
    assert!(projector.last_indicators().is_empty());
    assert_eq!(projector.config(), config);
    assert_eq!(projector.state_hash(), fresh.state_hash());

    // PIE snapshot restore brings back pre-batch clean state too.
    let _ = projector.project_batch(&[WaypointScreenSample::new(
        WaypointId(3),
        800,
        -300,
        false,
        3_000,
        5,
    )]);
    assert_ne!(projector.state_hash(), fresh.state_hash());
    projector.restore_pie_snapshot();
    assert_eq!(projector.state_hash(), fresh.state_hash());

    // Changing config changes state_hash deterministically.
    projector.update_config(OffscreenProjectorConfig::new(1280, 720, 40, 24, 6));
    assert_ne!(projector.state_hash(), fresh.state_hash());
}
