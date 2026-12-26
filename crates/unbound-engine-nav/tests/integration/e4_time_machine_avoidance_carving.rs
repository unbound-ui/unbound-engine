use std::collections::BTreeMap;

use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_core::{
    PieParticipant, TimeMachineParticipant, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};
use unbound_engine_nav::{
    AgentState, FlowFieldGrid, GridCoord, LocalAvoidanceConfig, NavAgentConfig, NavMeshBakeConfig,
    NavMeshInputGeometry, NavPathStep, NavRuntime, NavTileCoord, NavWorldBounds, ScheduledEntity,
    StaggeredScheduler, TiledNavMesh, TiledNavMeshConfig, bake_navmesh,
};

fn build_open_arena_geometry(max_x: f32, max_z: f32) -> NavMeshInputGeometry {
    let mut geom = NavMeshInputGeometry::new();
    geom.add_horizontal_plate(0.0, max_x, 0.0, max_z, 0.0);
    geom
}

fn fast_bake_config() -> NavMeshBakeConfig {
    NavMeshBakeConfig {
        agent_radius: 0.4,
        agent_height: 1.8,
        walkable_climb: 0.4,
        walkable_slope_angle_rad: 45.0_f32.to_radians(),
        cell_size_fraction: 2.0,
        cell_height_fraction: 4.0,
        min_region_size: 4,
        merge_region_size: 12,
        max_vertices_per_polygon: 6,
        detail_sample_dist: 6.0,
        detail_sample_max_error: 1.0,
    }
}

#[test]
fn time_machine_nav_participants_binary_snapshot_roundtrip_is_bit_exact() {
    let geom = build_open_arena_geometry(20.0, 20.0);
    let bake_cfg = fast_bake_config();
    let asset =
        bake_navmesh(&geom, &bake_cfg).unwrap_or_else(|err| panic!("bake arena failed: {err}"));

    let mut runtime = NavRuntime::new(bake_cfg.agent_radius);
    let _island = runtime
        .add_island(&asset, Vec3::ZERO, 0.0)
        .unwrap_or_else(|err| panic!("add island failed: {err}"));
    runtime.step(1.0 / 60.0);

    let agent_cfg = NavAgentConfig {
        radius: 0.4,
        desired_speed: 3.5,
        max_speed: 4.5,
        target_reached_distance: Some(0.5),
    };
    let a1 = runtime.add_agent(Vec3::new(2.0, 0.0, 6.0), agent_cfg);
    let a2 = runtime.add_agent(Vec3::new(18.0, 0.0, 14.0), agent_cfg);
    runtime
        .set_agent_path(
            a1,
            vec![
                Vec3::new(8.0, 0.0, 6.0),
                Vec3::new(14.0, 0.0, 10.0),
                Vec3::new(18.0, 0.0, 14.0),
            ],
        )
        .unwrap_or_else(|err| panic!("set path a1 failed: {err}"));
    let _ = runtime
        .compute_and_assign_agent_path(a2, Vec3::new(2.0, 0.0, 6.0))
        .unwrap_or_else(|err| panic!("compute path a2 failed: {err}"));

    let mut flow_field = FlowFieldGrid::new(20, 20, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("create flow field failed: {err}"));
    flow_field.fill_rect_blocked(GridCoord::new(9, 4), GridCoord::new(10, 14), true);
    flow_field.set_goals(&[GridCoord::new(18, 10)]);
    flow_field.rebuild();

    let mut scheduler = StaggeredScheduler::with_budget(8, 12)
        .unwrap_or_else(|err| panic!("create scheduler failed: {err}"));
    let candidates = [
        ScheduledEntity::new(1, 3),
        ScheduledEntity::new(2, 1),
        ScheduledEntity::new(9, 5),
    ];

    let mut tiled = TiledNavMesh::bake_all(
        &geom,
        TiledNavMeshConfig {
            bake: bake_cfg,
            tile_size_cells: 50,
            origin_xz: [0.0, 0.0],
        },
    )
    .unwrap_or_else(|err| panic!("bake_all tiled failed: {err}"));
    let obs_id = tiled
        .register_dynamic_obstacle(NavWorldBounds::new(
            Vec3::new(8.5, 0.0, 8.5),
            Vec3::new(11.5, 2.5, 11.5),
        ))
        .unwrap_or_else(|err| panic!("register dynamic obstacle failed: {err}"));
    let _ = tiled
        .rebuild_dirty_tiles(&geom)
        .unwrap_or_else(|err| panic!("rebuild dirty tiles failed: {err}"));

    let dt = 1.0 / 60.0;
    let avoid_cfg = LocalAvoidanceConfig::default();
    for _ in 0..25 {
        let _ = runtime.step_with_avoidance(dt, avoid_cfg);
        let _ = runtime.integrate_agent_motion(a1, dt);
        let _ = runtime.integrate_agent_motion(a2, dt);
        let _ = scheduler.select_next_due_entities(&candidates);
    }

    let expected_rt_hash = runtime.state_hash();
    let expected_ff_hash = flow_field.state_hash();
    let expected_sc_hash = scheduler.state_hash();
    let expected_tm_hash = tiled.state_hash();

    let expected_a1_pos = runtime.agent_position(a1).unwrap_or(Vec3::ZERO);
    let expected_a1_vel = runtime.agent_velocity(a1).unwrap_or(Vec3::ZERO);
    let expected_a1_cursor = runtime.agent_path_cursor(a1);
    let expected_a1_waypoints = runtime.agent_path_waypoints(a1).unwrap_or(&[]).to_vec();
    let expected_a2_pos = runtime.agent_position(a2).unwrap_or(Vec3::ZERO);
    let expected_a2_vel = runtime.agent_velocity(a2).unwrap_or(Vec3::ZERO);
    let expected_a2_cursor = runtime.agent_path_cursor(a2);

    let rt_kf = {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut runtime];
        capture_keyframe_from_participants(25, &mut p)
            .unwrap_or_else(|err| panic!("capture runtime keyframe failed: {err}"))
    };
    let ff_kf = {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut flow_field];
        capture_keyframe_from_participants(25, &mut p)
            .unwrap_or_else(|err| panic!("capture flow_field keyframe failed: {err}"))
    };
    let sc_kf = {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut scheduler];
        capture_keyframe_from_participants(25, &mut p)
            .unwrap_or_else(|err| panic!("capture scheduler keyframe failed: {err}"))
    };
    let tm_kf = {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut tiled];
        capture_keyframe_from_participants(25, &mut p)
            .unwrap_or_else(|err| panic!("capture tiled keyframe failed: {err}"))
    };

    for _ in 0..40 {
        let _ = runtime.step_with_avoidance(dt, avoid_cfg);
        let _ = runtime.integrate_agent_motion(a1, dt);
        let _ = runtime.integrate_agent_motion(a2, dt);
        let _ = scheduler.select_next_due_entities(&candidates);
    }
    let _ = runtime.advance_agent_path_cursor(a1);
    let _extra = runtime.add_agent(Vec3::new(4.0, 0.0, 4.0), agent_cfg);
    flow_field.set_goals(&[GridCoord::new(2, 2)]);
    flow_field.rebuild();
    assert!(tiled.remove_dynamic_obstacle(obs_id));
    let _ = tiled
        .rebuild_dirty_tiles(&geom)
        .unwrap_or_else(|err| panic!("rebuild after remove failed: {err}"));

    assert_ne!(runtime.state_hash(), expected_rt_hash);
    assert_ne!(flow_field.state_hash(), expected_ff_hash);
    assert_ne!(scheduler.state_hash(), expected_sc_hash);
    assert_ne!(tiled.state_hash(), expected_tm_hash);

    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut runtime];
        restore_keyframe_to_participants(&rt_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore runtime keyframe failed: {err}"));
    }
    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut flow_field];
        restore_keyframe_to_participants(&ff_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore flow_field keyframe failed: {err}"));
    }
    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut scheduler];
        restore_keyframe_to_participants(&sc_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore scheduler keyframe failed: {err}"));
    }
    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut tiled];
        restore_keyframe_to_participants(&tm_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore tiled keyframe failed: {err}"));
    }

    assert_eq!(runtime.state_hash(), expected_rt_hash);
    assert_eq!(flow_field.state_hash(), expected_ff_hash);
    assert_eq!(scheduler.state_hash(), expected_sc_hash);
    assert_eq!(tiled.state_hash(), expected_tm_hash);

    let restored_a1_pos = runtime.agent_position(a1).unwrap_or(Vec3::ZERO);
    let restored_a1_vel = runtime.agent_velocity(a1).unwrap_or(Vec3::ZERO);
    let restored_a2_pos = runtime.agent_position(a2).unwrap_or(Vec3::ZERO);
    let restored_a2_vel = runtime.agent_velocity(a2).unwrap_or(Vec3::ZERO);

    assert_eq!(restored_a1_pos.x.to_bits(), expected_a1_pos.x.to_bits());
    assert_eq!(restored_a1_pos.y.to_bits(), expected_a1_pos.y.to_bits());
    assert_eq!(restored_a1_pos.z.to_bits(), expected_a1_pos.z.to_bits());
    assert_eq!(restored_a1_vel.x.to_bits(), expected_a1_vel.x.to_bits());
    assert_eq!(restored_a1_vel.y.to_bits(), expected_a1_vel.y.to_bits());
    assert_eq!(restored_a1_vel.z.to_bits(), expected_a1_vel.z.to_bits());
    assert_eq!(runtime.agent_path_cursor(a1), expected_a1_cursor);
    assert_eq!(
        runtime.agent_path_waypoints(a1),
        Some(expected_a1_waypoints.as_slice())
    );
    assert_eq!(restored_a2_pos.x.to_bits(), expected_a2_pos.x.to_bits());
    assert_eq!(restored_a2_pos.y.to_bits(), expected_a2_pos.y.to_bits());
    assert_eq!(restored_a2_pos.z.to_bits(), expected_a2_pos.z.to_bits());
    assert_eq!(restored_a2_vel.x.to_bits(), expected_a2_vel.x.to_bits());
    assert_eq!(restored_a2_vel.y.to_bits(), expected_a2_vel.y.to_bits());
    assert_eq!(restored_a2_vel.z.to_bits(), expected_a2_vel.z.to_bits());
    assert_eq!(runtime.agent_path_cursor(a2), expected_a2_cursor);
    assert_eq!(runtime.agent_count(), 2);
    assert_eq!(tiled.dynamic_obstacle_count(), 1);

    let mut twin_runtime = NavRuntime::new(bake_cfg.agent_radius);
    let mut twin_flow = FlowFieldGrid::new(4, 4, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("create twin flow failed: {err}"));
    let mut twin_sched =
        StaggeredScheduler::new(1).unwrap_or_else(|err| panic!("create twin sched failed: {err}"));
    let small_geom = build_open_arena_geometry(6.0, 6.0);
    let mut twin_tiled = TiledNavMesh::bake_all(
        &small_geom,
        TiledNavMeshConfig {
            bake: bake_cfg,
            tile_size_cells: 16,
            origin_xz: [0.0, 0.0],
        },
    )
    .unwrap_or_else(|err| panic!("create twin tiled failed: {err}"));

    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut twin_runtime];
        restore_keyframe_to_participants(&rt_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore twin runtime failed: {err}"));
    }
    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut twin_flow];
        restore_keyframe_to_participants(&ff_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore twin flow failed: {err}"));
    }
    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut twin_sched];
        restore_keyframe_to_participants(&sc_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore twin sched failed: {err}"));
    }
    {
        let mut p: [&mut dyn TimeMachineParticipant; 1] = [&mut twin_tiled];
        restore_keyframe_to_participants(&tm_kf, &mut p)
            .unwrap_or_else(|err| panic!("restore twin tiled failed: {err}"));
    }

    assert_eq!(twin_flow.state_hash(), expected_ff_hash);
    assert_eq!(twin_sched.state_hash(), expected_sc_hash);
    assert_eq!(twin_tiled.state_hash(), expected_tm_hash);

    for _ in 0..30 {
        let _ = runtime.step_with_avoidance(dt, avoid_cfg);
        let _ = runtime.integrate_agent_motion(a1, dt);
        let _ = runtime.integrate_agent_motion(a2, dt);

        let _ = twin_runtime.step_with_avoidance(dt, avoid_cfg);
        let _ = twin_runtime.integrate_agent_motion(a1, dt);
        let _ = twin_runtime.integrate_agent_motion(a2, dt);
    }

    assert_eq!(runtime.state_hash(), twin_runtime.state_hash());
    assert_eq!(
        runtime.deterministic_hash(),
        twin_runtime.deterministic_hash()
    );
}

#[test]
fn deterministic_multi_agent_head_on_crossing_completes_without_deadlock() {
    let geom = build_open_arena_geometry(24.0, 20.0);
    let bake_cfg = fast_bake_config();
    let asset =
        bake_navmesh(&geom, &bake_cfg).unwrap_or_else(|err| panic!("bake arena failed: {err}"));

    let run_crossing = || -> ([u8; 32], [u8; 32], usize, f32) {
        let mut runtime = NavRuntime::new(bake_cfg.agent_radius);
        let _island = runtime
            .add_island(&asset, Vec3::ZERO, 0.0)
            .unwrap_or_else(|err| panic!("add island failed: {err}"));
        runtime.step(1.0 / 60.0);

        let agent_cfg = NavAgentConfig {
            radius: 0.4,
            desired_speed: 3.5,
            max_speed: 4.8,
            target_reached_distance: Some(0.65),
        };

        let lanes = [6.0_f32, 8.0, 10.0, 12.0, 14.0];
        let mut handles = Vec::with_capacity(lanes.len() * 2);
        for &z in &lanes {
            let left = runtime.add_agent(Vec3::new(3.0, 0.0, z), agent_cfg);
            let right = runtime.add_agent(Vec3::new(21.0, 0.0, z), agent_cfg);
            runtime
                .set_agent_target(left, Some(Vec3::new(21.0, 0.0, z)))
                .unwrap_or_else(|err| panic!("set left target failed: {err}"));
            runtime
                .set_agent_target(right, Some(Vec3::new(3.0, 0.0, z)))
                .unwrap_or_else(|err| panic!("set right target failed: {err}"));
            handles.push(left);
            handles.push(right);
        }

        let dt = 1.0 / 60.0;
        let avoid_cfg = LocalAvoidanceConfig::default();
        let mut min_pair_sep = f32::MAX;

        for _ in 0..480 {
            let resolved = runtime.step_with_avoidance(dt, avoid_cfg);
            for &h in &handles {
                let vel = resolved.get(&h).copied().unwrap_or(Vec3::ZERO);
                assert!(vel.is_finite(), "avoidance velocity must remain finite");
                let pos = runtime
                    .integrate_agent_motion(h, dt)
                    .unwrap_or_else(|err| panic!("integrate agent {h} failed: {err}"));
                assert!(pos.is_finite(), "integrated position must remain finite");
            }

            for i in 0..handles.len() {
                let pi = runtime.agent_position(handles[i]).unwrap_or(Vec3::ZERO);
                for &other in &handles[(i + 1)..] {
                    let pj = runtime.agent_position(other).unwrap_or(Vec3::ZERO);
                    let dist = Vec3::new(pi.x - pj.x, 0.0, pi.z - pj.z).length();
                    min_pair_sep = min_pair_sep.min(dist);
                }
            }

            if handles
                .iter()
                .all(|&h| runtime.agent_state(h) == Some(AgentState::ReachedTarget))
            {
                break;
            }
        }

        let reached = handles
            .iter()
            .filter(|&&h| runtime.agent_state(h) == Some(AgentState::ReachedTarget))
            .count();
        (
            runtime.state_hash(),
            runtime.deterministic_hash(),
            reached,
            min_pair_sep,
        )
    };

    let (state_a, det_a, reached_a, sep_a) = run_crossing();
    let (state_b, det_b, reached_b, sep_b) = run_crossing();

    assert_eq!(reached_a, 10, "all 10 head-on agents must reach targets");
    assert_eq!(reached_b, 10);
    assert!(
        sep_a > 0.45,
        "head-on agents collided too tightly: min_sep={sep_a}"
    );
    assert_eq!(sep_a.to_bits(), sep_b.to_bits());
    assert_eq!(state_a, state_b);
    assert_eq!(det_a, det_b);
}

#[test]
fn dynamic_obstacle_carving_recalculates_and_restores_tiled_navmesh_path() {
    let geom = build_open_arena_geometry(24.0, 16.0);
    let bake_cfg = fast_bake_config();

    let mut tiled = TiledNavMesh::bake_all(
        &geom,
        TiledNavMeshConfig {
            bake: bake_cfg,
            tile_size_cells: 40,
            origin_xz: [0.0, 0.0],
        },
    )
    .unwrap_or_else(|err| panic!("bake_all failed: {err}"));
    assert!(tiled.tile_count() >= 6);

    let mut runtime = NavRuntime::new(bake_cfg.agent_radius);
    let mut tile_islands: BTreeMap<NavTileCoord, u64> = BTreeMap::new();
    tiled
        .sync_to_runtime(&mut runtime, &mut tile_islands)
        .unwrap_or_else(|err| panic!("sync_to_runtime failed: {err}"));
    runtime.step(1.0 / 60.0);

    let start = Vec3::new(2.0, 0.0, 8.0);
    let goal = Vec3::new(22.0, 0.0, 8.0);
    let center = Vec3::new(12.0, 0.0, 8.0);

    assert!(runtime.sample_point(center).is_ok());
    let base_path = runtime
        .find_path(start, goal)
        .unwrap_or_else(|err| panic!("baseline find_path failed: {err}"));
    assert!(!base_path.is_empty());

    let obstacle_bounds =
        NavWorldBounds::new(Vec3::new(10.0, 0.0, 5.0), Vec3::new(14.0, 3.0, 11.0));
    let obs_id = tiled
        .register_dynamic_obstacle(obstacle_bounds)
        .unwrap_or_else(|err| panic!("register_dynamic_obstacle failed: {err}"));
    assert!(
        tiled.has_dirty_tiles(),
        "registering dynamic obstacle must dirty overlapping tiles"
    );

    let carve_report = tiled
        .rebuild_dirty_tiles_and_sync(&geom, &mut runtime, &mut tile_islands)
        .unwrap_or_else(|err| panic!("rebuild_dirty_tiles_and_sync failed: {err}"));
    assert!(!carve_report.rebaked_tiles.is_empty());
    assert!(!tiled.has_dirty_tiles());
    runtime.step(1.0 / 60.0);

    assert!(
        runtime.sample_point(center).is_err(),
        "center inside carved dynamic obstacle must no longer be walkable"
    );

    let detour_path = runtime
        .find_path(start, goal)
        .unwrap_or_else(|err| panic!("detour find_path failed: {err}"));
    let mut saw_detour_waypoint = false;
    for step in &detour_path {
        if let NavPathStep::Waypoint(pt) = *step {
            let inside_obstacle = pt.x > 10.2 && pt.x < 13.8 && pt.z > 5.2 && pt.z < 10.8;
            assert!(
                !inside_obstacle,
                "detour waypoint entered carved obstacle: {pt:?}"
            );
            if (pt.z - 8.0).abs() > 2.2 {
                saw_detour_waypoint = true;
            }
        }
    }
    assert!(
        saw_detour_waypoint,
        "expected path to detour around dynamic obstacle: {detour_path:?}"
    );

    assert!(tiled.remove_dynamic_obstacle(obs_id));
    assert!(
        tiled.has_dirty_tiles(),
        "removing dynamic obstacle must dirty overlapping tiles"
    );

    let restore_report = tiled
        .rebuild_dirty_tiles_and_sync(&geom, &mut runtime, &mut tile_islands)
        .unwrap_or_else(|err| panic!("restore rebuild_dirty_tiles_and_sync failed: {err}"));
    assert!(!restore_report.rebaked_tiles.is_empty());
    assert!(!tiled.has_dirty_tiles());
    runtime.step(1.0 / 60.0);

    assert!(
        runtime.sample_point(center).is_ok(),
        "center must become walkable again after removing dynamic obstacle"
    );
    let restored_path = runtime
        .find_path(start, goal)
        .unwrap_or_else(|err| panic!("restored find_path failed: {err}"));
    assert!(!restored_path.is_empty());
}
