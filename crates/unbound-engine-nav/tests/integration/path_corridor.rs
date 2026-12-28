use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_nav::{
    CorridorAgentId, CorridorCornerKind, CorridorMoveStatus, CorridorNavTopology,
    CorridorOffMeshTransition, CorridorPolyId, CorridorPolygon, CorridorPortal, DynamicObstacleId,
    DynamicObstacleRegistry, DynamicObstacleShape, OffMeshLinkId, OffMeshLinkKind, PathCorridor,
    PathCorridorConfig, PathCorridorError, PathCorridorManager,
};

fn build_s_bend_topology() -> CorridorNavTopology {
    let mut topo = CorridorNavTopology::new();
    topo.add_polygon(CorridorPolygon::from_vertices(
        CorridorPolyId::new(1),
        vec![
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(2.0, 0.0, 0.0),
            Vec3::new(2.0, 0.0, 4.0),
            Vec3::new(0.0, 0.0, 4.0),
        ],
    ));
    topo.add_polygon(CorridorPolygon::from_vertices(
        CorridorPolyId::new(2),
        vec![
            Vec3::new(0.0, 0.0, 4.0),
            Vec3::new(2.0, 0.0, 4.0),
            Vec3::new(2.0, 0.0, 6.0),
            Vec3::new(0.0, 0.0, 6.0),
        ],
    ));
    topo.add_polygon(CorridorPolygon::from_vertices(
        CorridorPolyId::new(3),
        vec![
            Vec3::new(2.0, 0.0, 4.0),
            Vec3::new(6.0, 0.0, 4.0),
            Vec3::new(6.0, 0.0, 6.0),
            Vec3::new(2.0, 0.0, 6.0),
        ],
    ));
    topo.add_polygon(CorridorPolygon::from_vertices(
        CorridorPolyId::new(4),
        vec![
            Vec3::new(6.0, 0.0, 4.0),
            Vec3::new(8.0, 0.0, 4.0),
            Vec3::new(8.0, 0.0, 6.0),
            Vec3::new(6.0, 0.0, 6.0),
        ],
    ));
    topo.add_polygon(CorridorPolygon::from_vertices(
        CorridorPolyId::new(5),
        vec![
            Vec3::new(6.0, 0.0, 6.0),
            Vec3::new(8.0, 0.0, 6.0),
            Vec3::new(8.0, 0.0, 10.0),
            Vec3::new(6.0, 0.0, 10.0),
        ],
    ));

    topo.add_bidirectional_portal(
        CorridorPolyId::new(1),
        CorridorPolyId::new(2),
        Vec3::new(0.0, 0.0, 4.0),
        Vec3::new(2.0, 0.0, 4.0),
    );
    topo.add_bidirectional_portal(
        CorridorPolyId::new(2),
        CorridorPolyId::new(3),
        Vec3::new(2.0, 0.0, 6.0),
        Vec3::new(2.0, 0.0, 4.0),
    );
    topo.add_bidirectional_portal(
        CorridorPolyId::new(3),
        CorridorPolyId::new(4),
        Vec3::new(6.0, 0.0, 6.0),
        Vec3::new(6.0, 0.0, 4.0),
    );
    topo.add_bidirectional_portal(
        CorridorPolyId::new(4),
        CorridorPolyId::new(5),
        Vec3::new(6.0, 0.0, 6.0),
        Vec3::new(8.0, 0.0, 6.0),
    );
    topo
}

#[test]
fn funnel_s_bend_advancement_and_off_mesh_link_handoff() {
    let mut topo = build_s_bend_topology();
    topo.add_polygon(CorridorPolygon::from_vertices(
        CorridorPolyId::new(6),
        vec![
            Vec3::new(12.0, 2.0, 8.0),
            Vec3::new(16.0, 2.0, 8.0),
            Vec3::new(16.0, 2.0, 12.0),
            Vec3::new(12.0, 2.0, 12.0),
        ],
    ));
    let link_id = OffMeshLinkId::new(77);
    topo.add_off_mesh_portal(
        CorridorPolyId::new(5),
        CorridorPolyId::new(6),
        CorridorOffMeshTransition::new(
            link_id,
            OffMeshLinkKind::Jump,
            Vec3::new(7.5, 0.0, 9.5),
            Vec3::new(12.5, 2.0, 9.5),
            CorridorPolyId::new(6),
        ),
    );

    let polys = vec![
        CorridorPolyId::new(1),
        CorridorPolyId::new(2),
        CorridorPolyId::new(3),
        CorridorPolyId::new(4),
        CorridorPolyId::new(5),
        CorridorPolyId::new(6),
    ];
    let mut corridor = PathCorridor::new(PathCorridorConfig::default());
    corridor
        .set_corridor_from_topology(
            Vec3::new(1.0, 0.0, 1.0),
            Vec3::new(15.0, 2.0, 11.0),
            polys,
            &topo,
            0,
        )
        .unwrap_or_else(|err| panic!("set_corridor_from_topology failed: {err}"));

    let corners = corridor.find_corners(8);
    assert_eq!(corners.len(), 3);
    assert_eq!(corners[0].kind, CorridorCornerKind::Straight);
    assert!((corners[0].position - Vec3::new(2.0, 0.0, 4.0)).length() < 1.0e-4);
    assert_eq!(corners[1].kind, CorridorCornerKind::Straight);
    assert!((corners[1].position - Vec3::new(6.0, 0.0, 6.0)).length() < 1.0e-4);
    assert!(corners[2].is_off_mesh_link());
    assert_eq!(corners[2].off_mesh_link_id(), Some(link_id));
    assert!((corners[2].position - Vec3::new(7.5, 0.0, 9.5)).length() < 1.0e-4);

    let limited = corridor.find_corners(2);
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0], corners[0]);
    assert_eq!(limited[1], corners[1]);

    let m1 = corridor.move_position(Vec3::new(4.0, 0.0, 5.0), 1, Some(&topo));
    assert_eq!(m1.status, CorridorMoveStatus::Active);
    assert_eq!(m1.current_poly, Some(CorridorPolyId::new(3)));
    assert_eq!(m1.current_poly_index, 2);
    assert_eq!(m1.advanced_polys, 2);

    let m2 = corridor.move_position(Vec3::new(7.4, 0.0, 9.4), 2, Some(&topo));
    assert_eq!(
        m2.status,
        CorridorMoveStatus::ApproachingOffMeshLink(link_id)
    );
    assert_eq!(m2.current_poly, Some(CorridorPolyId::new(5)));

    let transition = corridor
        .begin_off_mesh_link(3)
        .unwrap_or_else(|err| panic!("begin_off_mesh_link failed: {err}"));
    assert_eq!(transition.link_id, link_id);
    assert!(corridor.active_off_mesh_link().is_some());

    let wrong = corridor.complete_off_mesh_link(OffMeshLinkId::new(999), 4);
    assert!(matches!(
        wrong,
        Err(PathCorridorError::OffMeshLinkMismatch { .. })
    ));

    let landed = corridor
        .complete_off_mesh_link(link_id, 5)
        .unwrap_or_else(|err| panic!("complete_off_mesh_link failed: {err}"));
    assert_eq!(landed, CorridorPolyId::new(6));
    assert!(corridor.active_off_mesh_link().is_none());

    let post_corners = corridor.find_corners(4);
    assert_eq!(post_corners.len(), 1);
    assert!(post_corners[0].is_goal());
    assert!((post_corners[0].position - Vec3::new(15.0, 2.0, 11.0)).length() < 1.0e-4);

    let m3 = corridor.move_position(Vec3::new(15.0, 2.0, 11.0), 6, Some(&topo));
    assert_eq!(m3.status, CorridorMoveStatus::ReachedGoal);
    assert!(m3.reached_goal);
}

#[test]
fn dynamic_obstacle_invalidation_detects_blocked_corridor_segments() {
    let topo = build_s_bend_topology();
    let polys = vec![
        CorridorPolyId::new(1),
        CorridorPolyId::new(2),
        CorridorPolyId::new(3),
        CorridorPolyId::new(4),
        CorridorPolyId::new(5),
    ];
    let mut corridor = PathCorridor::default();
    corridor
        .set_corridor_from_topology(
            Vec3::new(1.0, 0.0, 1.0),
            Vec3::new(7.0, 0.0, 9.0),
            polys,
            &topo,
            0,
        )
        .unwrap_or_else(|err| panic!("set_corridor failed: {err}"));

    let mut registry = DynamicObstacleRegistry::new();
    let clear_report = corridor.detect_dynamic_obstacle_invalidation(&registry, Some(&topo));
    assert!(!clear_report.invalidated);
    assert!(clear_report.blocking_obstacle_ids.is_empty());

    let obs_id = DynamicObstacleId::new(42);
    let _ = registry.add(
        obs_id,
        DynamicObstacleShape::circle(Vec2::new(4.0, 5.0), 0.8),
    );
    let blocked_report = corridor.detect_dynamic_obstacle_invalidation(&registry, Some(&topo));
    assert!(blocked_report.invalidated);
    assert_eq!(blocked_report.blocking_obstacle_ids, vec![obs_id]);
    assert!(
        blocked_report
            .invalidated_poly_ids
            .contains(&CorridorPolyId::new(3))
    );
    assert_eq!(blocked_report.registry_revision, registry.revision());

    let _ = registry.set_enabled(obs_id, false);
    let disabled_report = corridor.detect_dynamic_obstacle_invalidation(&registry, Some(&topo));
    assert!(!disabled_report.invalidated);
}

#[test]
fn deviation_stall_detection_and_optimize_path_topology_prefix_and_shortcut_repair() {
    let mut topo = build_s_bend_topology();
    topo.add_polygon(CorridorPolygon::from_vertices(
        CorridorPolyId::new(10),
        vec![
            Vec3::new(-4.0, 0.0, 0.0),
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 0.0, 4.0),
            Vec3::new(-4.0, 0.0, 4.0),
        ],
    ));
    topo.add_bidirectional_portal(
        CorridorPolyId::new(10),
        CorridorPolyId::new(1),
        Vec3::new(0.0, 0.0, 4.0),
        Vec3::new(0.0, 0.0, 0.0),
    );
    topo.add_bidirectional_portal(
        CorridorPolyId::new(1),
        CorridorPolyId::new(3),
        Vec3::new(2.0, 0.0, 4.5),
        Vec3::new(2.0, 0.0, 4.0),
    );

    let cfg = PathCorridorConfig {
        deviation_threshold: 1.0,
        stall_tick_threshold: 3,
        ..PathCorridorConfig::default()
    };
    let mut corridor = PathCorridor::new(cfg);
    corridor
        .set_corridor_from_topology(
            Vec3::new(1.0, 0.0, 1.0),
            Vec3::new(7.0, 0.0, 9.0),
            vec![
                CorridorPolyId::new(1),
                CorridorPolyId::new(2),
                CorridorPolyId::new(1),
                CorridorPolyId::new(2),
                CorridorPolyId::new(3),
                CorridorPolyId::new(4),
                CorridorPolyId::new(5),
            ],
            &topo,
            0,
        )
        .unwrap_or_else(|err| panic!("set_corridor failed: {err}"));

    for tick in 1_u64..=3 {
        let m = corridor.move_position(Vec3::new(1.0, 0.0, 1.0), tick, Some(&topo));
        if tick == 3 {
            assert_eq!(m.status, CorridorMoveStatus::Stalled);
            assert!(m.is_stalled);
            assert_eq!(m.stall_ticks, 3);
        }
    }

    let deviated = corridor.move_position(Vec3::new(-2.5, 0.0, 2.0), 4, Some(&topo));
    assert_eq!(deviated.status, CorridorMoveStatus::Deviated);
    assert!(deviated.is_deviated);
    assert!(deviated.deviation_distance > 1.0);

    let opt = corridor.optimize_path_topology(&topo, 5);
    assert!(opt.repaired);
    assert!(opt.inserted_prefix_polys >= 1);
    assert!(opt.shortcuts_applied >= 1);
    assert_eq!(opt.current_poly, Some(CorridorPolyId::new(10)));
    assert!(!corridor.is_deviated());
    assert!(!corridor.is_stalled());
    assert_eq!(
        corridor.remaining_polys(),
        &[
            CorridorPolyId::new(10),
            CorridorPolyId::new(1),
            CorridorPolyId::new(3),
            CorridorPolyId::new(4),
            CorridorPolyId::new(5),
        ]
    );
}

#[test]
fn dual_run_and_out_of_order_multi_agent_registration_produce_bit_exact_state_hash() {
    let topo = build_s_bend_topology();

    let run_scenario = |registration_order: &[u64]| -> ([u8; 32], Vec<Vec3>) {
        let mut manager = PathCorridorManager::new();
        for &raw_id in registration_order {
            let mut corridor = PathCorridor::default();
            let offset = (raw_id as f32) * 0.05;
            corridor
                .set_corridor_from_topology(
                    Vec3::new(0.5 + offset, 0.0, 0.5 + offset),
                    Vec3::new(7.0, 0.0, 9.0),
                    vec![
                        CorridorPolyId::new(1),
                        CorridorPolyId::new(2),
                        CorridorPolyId::new(3),
                        CorridorPolyId::new(4),
                        CorridorPolyId::new(5),
                    ],
                    &topo,
                    0,
                )
                .unwrap_or_else(|err| panic!("set_corridor failed: {err}"));
            manager
                .register_agent(CorridorAgentId::new(raw_id), corridor)
                .unwrap_or_else(|err| panic!("register_agent failed: {err}"));
        }

        let sorted_ids = [1_u64, 2, 3, 4, 5];
        for step in 1_u64..=10 {
            let _ = manager.advance_tick();
            for &raw_id in &sorted_ids {
                let id = CorridorAgentId::new(raw_id);
                let next_pos = if step <= 4 {
                    Vec3::new(1.0, 0.0, step as f32 * 1.2)
                } else {
                    Vec3::new(1.0 + (step - 4) as f32 * 1.0, 0.0, 5.0)
                };
                let _ = manager
                    .move_agent(id, next_pos, Some(&topo))
                    .unwrap_or_else(|err| panic!("move_agent failed: {err}"));
            }
            if step == 5 {
                let _ = manager.optimize_all_topologies(&topo);
            }
        }

        let first_corners: Vec<Vec3> = manager
            .iter()
            .filter_map(|(_, c)| c.cached_corners().first().map(|corner| corner.position))
            .collect();
        (manager.state_hash(), first_corners)
    };

    let (hash_asc_1, corners_asc_1) = run_scenario(&[1, 2, 3, 4, 5]);
    let (hash_asc_2, corners_asc_2) = run_scenario(&[1, 2, 3, 4, 5]);
    let (hash_shuffled, corners_shuffled) = run_scenario(&[5, 2, 4, 1, 3]);

    assert_eq!(hash_asc_1, hash_asc_2);
    assert_eq!(hash_asc_1, hash_shuffled);
    assert_eq!(corners_asc_1, corners_asc_2);
    assert_eq!(corners_asc_1, corners_shuffled);
}

#[test]
fn pie_participant_roundtrip_leaves_zero_residual_for_corridor_and_manager() {
    let topo = build_s_bend_topology();
    let mut corridor = PathCorridor::default();
    corridor
        .set_corridor_from_topology(
            Vec3::new(1.0, 0.0, 1.0),
            Vec3::new(7.0, 0.0, 9.0),
            vec![
                CorridorPolyId::new(1),
                CorridorPolyId::new(2),
                CorridorPolyId::new(3),
                CorridorPolyId::new(4),
                CorridorPolyId::new(5),
            ],
            &topo,
            0,
        )
        .unwrap_or_else(|err| panic!("set_corridor failed: {err}"));

    let mut manager = PathCorridorManager::new();
    manager
        .register_agent(CorridorAgentId::new(1), corridor.clone())
        .unwrap_or_else(|err| panic!("register_agent failed: {err}"));

    let pre_corridor_hash = corridor.state_hash();
    let pre_corridor_index = corridor.current_poly_index();
    let pre_corridor_corners = corridor.cached_corners().to_vec();
    let pre_manager_hash = manager.state_hash();

    {
        let participants: &mut [&mut dyn PieParticipant] = &mut [&mut corridor, &mut manager];
        for participant in participants.iter_mut() {
            assert!(!participant.participant_name().is_empty());
            participant.capture_pie_snapshot();
        }
    }

    let _ = corridor.move_position(Vec3::new(4.0, 0.0, 5.0), 10, Some(&topo));
    let _ = corridor.move_position(Vec3::new(7.0, 0.0, 8.0), 11, Some(&topo));
    assert_ne!(corridor.current_poly_index(), pre_corridor_index);
    assert_ne!(corridor.state_hash(), pre_corridor_hash);

    let _ = manager.advance_tick();
    let _ = manager.move_agent(
        CorridorAgentId::new(1),
        Vec3::new(4.0, 0.0, 5.0),
        Some(&topo),
    );
    manager.upsert_agent(CorridorAgentId::new(99), PathCorridor::default());
    assert_eq!(manager.agent_count(), 2);
    assert_ne!(manager.state_hash(), pre_manager_hash);

    corridor.reset_pie_state();
    manager.reset_pie_state();
    assert!(corridor.is_empty());
    assert_eq!(corridor.current_poly_index(), 0);
    assert!(corridor.cached_corners().is_empty());
    assert!(manager.is_empty());
    assert_eq!(manager.logical_tick(), 0);

    corridor.restore_pie_snapshot();
    manager.restore_pie_snapshot();

    assert_eq!(corridor.state_hash(), pre_corridor_hash);
    assert_eq!(corridor.current_poly_index(), pre_corridor_index);
    assert_eq!(corridor.cached_corners(), pre_corridor_corners.as_slice());
    assert_eq!(manager.state_hash(), pre_manager_hash);
    assert_eq!(manager.agent_count(), 1);
    assert_eq!(manager.logical_tick(), 0);
    assert!(manager.agent(CorridorAgentId::new(99)).is_none());
}

#[test]
fn zero_panic_edge_cases_for_degenerate_portals_and_invalid_inputs() {
    let mut corridor = PathCorridor::default();
    let mismatch = corridor.set_corridor(
        Vec3::ZERO,
        Vec3::new(5.0, 0.0, 5.0),
        vec![CorridorPolyId::new(1), CorridorPolyId::new(2)],
        Vec::new(),
        0,
    );
    assert!(matches!(
        mismatch,
        Err(PathCorridorError::CorridorLengthMismatch {
            poly_count: 2,
            portal_count: 0
        })
    ));

    let collinear_portals = vec![
        CorridorPortal::new(
            CorridorPolyId::new(1),
            CorridorPolyId::new(2),
            Vec3::new(0.0, 0.0, 2.0),
            Vec3::new(0.0, 0.0, 2.0),
        ),
        CorridorPortal::new(
            CorridorPolyId::new(2),
            CorridorPolyId::new(3),
            Vec3::new(0.0, 0.0, 4.0),
            Vec3::new(0.0, 0.0, 4.0),
        ),
    ];
    corridor
        .set_corridor(
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 0.0, 6.0),
            vec![
                CorridorPolyId::new(1),
                CorridorPolyId::new(2),
                CorridorPolyId::new(3),
            ],
            collinear_portals,
            0,
        )
        .unwrap_or_else(|err| panic!("collinear set_corridor failed: {err}"));

    let corners = corridor.find_corners(4);
    assert_eq!(corners.len(), 1);
    assert!(corners[0].is_goal());
    assert!(corridor.find_corners(0).is_empty());

    let bad_move = corridor.move_position(Vec3::new(f32::INFINITY, f32::NAN, 0.0), 1, None);
    assert_eq!(bad_move.status, CorridorMoveStatus::InvalidInput);
}
