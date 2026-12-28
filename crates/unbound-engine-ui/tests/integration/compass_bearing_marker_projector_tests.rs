use unbound_engine_core::PieParticipant;
use unbound_engine_ui::{
    COMPASS_BEARING_MARKER_PROJECTOR_PIE_PARTICIPANT_NAME, CompassBearingMarkerProjector,
    CompassConfig, CompassEdgePin, CompassError, CompassMarkerId, CompassMarkerInput,
};

#[test]
fn compass_bearing_marker_projector_fov_culling_wraparound_and_edge_pinning() {
    // 120° FOV, 600px bar -> 5 px per degree, center at 300px.
    let config = CompassConfig::new(120_000, 600, 10, 500_000, 16);
    let mut projector = CompassBearingMarkerProjector::new(config).expect("valid config");

    // Facing 355° (just west of North) to exercise 0°/360° wraparound.
    projector.set_observer(0, 0, 355_000);

    // North (0°) -> +5° relative -> bar_x = 300 + 25 = 325, InView.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(1),
        0,
        10_000,
        10,
        false,
    ));

    // North-West (315°) -> -40° relative -> bar_x = 300 - 200 = 100, InView.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(2),
        -10_000,
        10_000,
        8,
        false,
    ));

    // East (90°) -> +95° relative (outside +60° half-FOV), pin_to_edge = false -> culled.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(3),
        10_000,
        0,
        50,
        false,
    ));

    // East (90°) -> +95° relative, pin_to_edge = true -> PinnedRight at 600px.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(4),
        20_000,
        0,
        20,
        true,
    ));

    // West (270°) -> -85° relative, pin_to_edge = true -> PinnedLeft at 0px.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(5),
        -20_000,
        0,
        30,
        true,
    ));

    // Beyond max_visible_range_mm (600m > 500m) -> culled.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(6),
        0,
        600_000,
        100,
        true,
    ));

    let slots = projector.project();
    assert_eq!(slots.len(), 4);

    // Ordered left-to-right: PinnedLeft (0), NW (100), N (325), PinnedRight (600).
    assert_eq!(slots[0].primary_id, CompassMarkerId(5));
    assert_eq!(slots[0].bar_x_px, 0);
    assert_eq!(slots[0].pin_state, CompassEdgePin::PinnedLeft);
    assert_eq!(slots[0].signed_bearing_mdeg, -85_000);

    assert_eq!(slots[1].primary_id, CompassMarkerId(2));
    assert_eq!(slots[1].bar_x_px, 100);
    assert_eq!(slots[1].pin_state, CompassEdgePin::InView);
    assert_eq!(slots[1].signed_bearing_mdeg, -40_000);

    assert_eq!(slots[2].primary_id, CompassMarkerId(1));
    assert_eq!(slots[2].bar_x_px, 325);
    assert_eq!(slots[2].pin_state, CompassEdgePin::InView);
    assert_eq!(slots[2].signed_bearing_mdeg, 5_000);

    assert_eq!(slots[3].primary_id, CompassMarkerId(4));
    assert_eq!(slots[3].bar_x_px, 600);
    assert_eq!(slots[3].pin_state, CompassEdgePin::PinnedRight);
    assert_eq!(slots[3].signed_bearing_mdeg, 95_000);

    // Removing a marker updates count and projection.
    assert!(projector.remove_marker(CompassMarkerId(1)));
    assert!(!projector.remove_marker(CompassMarkerId(999)));
    assert_eq!(projector.marker_count(), 5);
    assert_eq!(projector.project().len(), 3);
}

#[test]
fn compass_bearing_marker_projector_clustering_priority_tiebreaks_and_slot_cap() {
    // 120° FOV, 600px bar, min_cluster_gap_px = 30, max_rendered_slots = 2.
    let config = CompassConfig::new(120_000, 600, 30, 500_000, 2);
    let mut projector = CompassBearingMarkerProjector::new(config).expect("valid config");
    projector.set_observer(0, 0, 0);

    // Cluster A near center (0°, x=300):
    // - id=10: priority=50, dist=10_000
    // - id=20: priority=80, dist=20_000 (highest priority -> primary)
    // - id=5:  priority=80, dist=15_000 (same priority=80, closer -> wins primary over id=20!)
    // - id=3:  priority=80, dist=15_000 (same priority=80, same dist=15_000, lower id -> wins primary!)
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(10),
        0,
        10_000,
        50,
        false,
    ));
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(20),
        200,
        20_000,
        80,
        false,
    ));
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(5),
        0,
        15_000,
        80,
        false,
    ));
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(3),
        0,
        15_000,
        80,
        false,
    ));

    // Cluster B far left (-45°, x=75), priority=40.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(30),
        -10_000,
        10_000,
        40,
        false,
    ));

    // Cluster C far right (+45°, x=525), priority=90.
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(40),
        10_000,
        10_000,
        90,
        false,
    ));

    let slots = projector.project();
    // 3 clusters exist, capped to top 2 by priority: Cluster C (90) and Cluster A (80).
    assert_eq!(slots.len(), 2);

    // Output sorted left-to-right: Cluster A (center) then Cluster C (right).
    assert_eq!(slots[0].primary_id, CompassMarkerId(3));
    assert_eq!(slots[0].highest_priority, 80);
    assert_eq!(slots[0].distance_mm, 15_000);
    assert_eq!(
        slots[0].clustered_ids,
        vec![
            CompassMarkerId(3),
            CompassMarkerId(5),
            CompassMarkerId(20),
            CompassMarkerId(10),
        ]
    );

    assert_eq!(slots[1].primary_id, CompassMarkerId(40));
    assert_eq!(slots[1].highest_priority, 90);
    assert_eq!(slots[1].clustered_ids, vec![CompassMarkerId(40)]);
    assert!(slots[1].bar_x_px.abs_diff(slots[0].bar_x_px) >= config.min_cluster_gap_px);
}

#[test]
fn compass_bearing_marker_projector_insertion_order_independence_and_extreme_coords() {
    let config = CompassConfig::new(180_000, 720, 24, 0, 16);
    let markers = [
        CompassMarkerInput::new(CompassMarkerId(101), 50_000, 50_000, 10, false),
        CompassMarkerInput::new(CompassMarkerId(7), -30_000, 80_000, 25, true),
        CompassMarkerInput::new(CompassMarkerId(42), i64::MAX, i64::MIN, 5, true),
        CompassMarkerInput::new(CompassMarkerId(19), i64::MIN, i64::MAX, 5, true),
        CompassMarkerInput::new(CompassMarkerId(3), 0, 0, 99, false),
    ];

    let mut forward = CompassBearingMarkerProjector::new(config).expect("valid config");
    let mut reverse = CompassBearingMarkerProjector::new(config).expect("valid config");

    forward.set_observer(0, 0, i64::MIN);
    reverse.set_observer(0, 0, i64::MIN);

    for &m in &markers {
        forward.upsert_marker(m);
    }
    for &m in markers.iter().rev() {
        reverse.upsert_marker(m);
    }

    assert_eq!(forward.state_hash(), reverse.state_hash());
    assert_eq!(forward.project(), reverse.project());

    // Extreme i64::MAX heading also works with zero panic.
    forward.set_observer(i64::MAX, i64::MIN, i64::MAX);
    let _ = forward.project();
}

#[test]
fn compass_bearing_marker_projector_pie_participant_snapshot_reset_and_restore() {
    let config = CompassConfig::new(120_000, 640, 24, 250_000, 12);
    let mut projector = CompassBearingMarkerProjector::new(config).expect("valid config");
    assert_eq!(
        projector.participant_name(),
        COMPASS_BEARING_MARKER_PROJECTOR_PIE_PARTICIPANT_NAME
    );

    // Editor state before entering PIE.
    projector.set_observer(1_000, 2_000, 45_000);
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(1),
        1_000,
        12_000,
        15,
        true,
    ));
    let pre_pie_hash = PieParticipant::state_hash(&projector);
    let pre_pie_slots = projector.project();

    // Enter PIE: capture snapshot and reset to clean state.
    projector.capture_pie_snapshot();
    projector.reset_pie_state();

    let fresh = CompassBearingMarkerProjector::new(config).expect("valid config");
    assert_eq!(projector.marker_count(), 0);
    assert_eq!(projector.observer_position_mm(), (0, 0));
    assert_eq!(projector.observer_heading_mdeg(), 0);
    assert_eq!(projector.state_hash(), fresh.state_hash());
    assert!(projector.project().is_empty());

    // Mutate heavily during PIE session.
    projector.set_observer(-50_000, 90_000, -725_000);
    projector.upsert_marker(CompassMarkerInput::new(
        CompassMarkerId(77),
        -40_000,
        100_000,
        99,
        false,
    ));
    assert_ne!(projector.state_hash(), pre_pie_hash);
    assert_ne!(projector.state_hash(), fresh.state_hash());

    // Exit PIE: restore snapshot bit-for-bit.
    projector.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&projector), pre_pie_hash);
    assert_eq!(projector.project(), pre_pie_slots);
    assert_eq!(projector.observer_position_mm(), (1_000, 2_000));
    assert_eq!(projector.observer_heading_mdeg(), 45_000);
    assert_eq!(projector.marker_count(), 1);
}

#[test]
fn compass_bearing_marker_projector_invalid_config_error() {
    assert_eq!(
        CompassBearingMarkerProjector::new(CompassConfig::new(0, 640, 16, 100_000, 8)),
        Err(CompassError::InvalidConfig)
    );
    assert_eq!(
        CompassBearingMarkerProjector::new(CompassConfig::new(360_001, 640, 16, 100_000, 8)),
        Err(CompassError::InvalidConfig)
    );
    assert_eq!(
        CompassBearingMarkerProjector::new(CompassConfig::new(120_000, 0, 16, 100_000, 8)),
        Err(CompassError::InvalidConfig)
    );
}
