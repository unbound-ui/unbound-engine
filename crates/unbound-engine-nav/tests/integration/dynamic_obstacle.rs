use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;
use unbound_engine_nav::{
    DynamicObstacleChangeKind, DynamicObstacleError, DynamicObstacleId, DynamicObstacleRegistry,
    DynamicObstacleShape, FlowFieldGrid, GridCoord, IMPASSABLE_CELL, InvalidationReason,
    PathInvalidationPlanner, ReplanMode, StaticNavGrid,
};

#[test]
fn wf1_nav03_detects_exact_segment_invalidation_on_add_move_and_remove() {
    let grid = StaticNavGrid::new(20, 10, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create static nav grid: {err}"));
    let planner = PathInvalidationPlanner::new(grid, 0.2);
    let mut registry = DynamicObstacleRegistry::new();

    // Straight horizontal polyline across y = 5.5 from x = 0.5 to x = 10.5 (10 segments).
    let polyline: Vec<Vec2> = (0..=10).map(|x| Vec2::new(x as f32 + 0.5, 5.5)).collect();

    // Baseline: no obstacles => not invalidated.
    let clean = planner.detect_invalidation(&polyline, &registry, None);
    assert!(!clean.invalidated);
    assert!(!clean.requires_replan);
    assert_eq!(clean.affected_segment_range, None);
    assert!(clean.hit_obstacle_ids.is_empty());

    // 1. Add circle obstacle blocking segment 4 ([4.5, 5.5] -> [5.5, 5.5]).
    let obs_id = DynamicObstacleId::new(42);
    let add_change = registry
        .add(
            obs_id,
            DynamicObstacleShape::circle(Vec2::new(5.0, 5.5), 0.25),
        )
        .unwrap_or_else(|err| panic!("add failed: {err}"));
    assert_eq!(add_change.kind, DynamicObstacleChangeKind::Added);
    let add_batch = registry.take_pending_changes();

    let after_add = planner.detect_invalidation(&polyline, &registry, Some(&add_batch));
    assert!(after_add.invalidated);
    assert!(after_add.requires_replan);
    assert_eq!(after_add.affected_segment_range, Some((4, 4)));
    assert_eq!(after_add.hit_obstacle_ids, vec![obs_id]);
    assert!(
        after_add
            .reasons
            .contains(&InvalidationReason::BlockedByObstacle)
    );
    assert_eq!(after_add.affected_segments.len(), 1);
    assert_eq!(after_add.affected_segments[0].segment_index, 4);
    assert_eq!(after_add.affected_segments[0].hit_obstacles, vec![obs_id]);

    // 2. Move obstacle onto segment 7 ([7.5, 5.5] -> [8.5, 5.5]).
    let move_change = registry
        .update(
            obs_id,
            DynamicObstacleShape::circle(Vec2::new(8.0, 5.5), 0.35),
        )
        .unwrap_or_else(|err| panic!("update failed: {err}"));
    assert_eq!(move_change.kind, DynamicObstacleChangeKind::Updated);
    let move_batch = registry.take_pending_changes();

    let after_move = planner.detect_invalidation(&polyline, &registry, Some(&move_batch));
    assert!(after_move.invalidated);
    assert!(after_move.requires_replan);
    assert_eq!(after_move.hit_obstacle_ids, vec![obs_id]);
    assert!(
        after_move
            .reasons
            .contains(&InvalidationReason::ObstacleMovedIntoPath)
    );
    assert!(
        after_move
            .reasons
            .contains(&InvalidationReason::ObstacleRemovedNearPath)
    );
    assert!(
        after_move
            .affected_segments
            .iter()
            .any(|seg| seg.segment_index == 7)
    );

    // 3. Remove obstacle -> triggers removal invalidation near segment 7, and subsequent check without batch is clean.
    let removed = registry.remove(obs_id);
    assert_eq!(
        removed.map(|c| c.kind),
        Some(DynamicObstacleChangeKind::Removed)
    );
    let remove_batch = registry.take_pending_changes();

    let after_remove = planner.detect_invalidation(&polyline, &registry, Some(&remove_batch));
    assert!(after_remove.invalidated);
    assert!(after_remove.requires_replan);
    assert_eq!(after_remove.hit_obstacle_ids, vec![obs_id]);
    assert!(
        after_remove
            .reasons
            .contains(&InvalidationReason::ObstacleRemovedNearPath)
    );

    let settled = planner.detect_invalidation(&polyline, &registry, None);
    assert!(!settled.invalidated);
    assert!(!settled.requires_replan);
}

#[test]
fn wf1_nav03_replans_detour_around_dynamic_obstacle_and_errors_when_sealed() {
    let mut flow_field = FlowFieldGrid::new(16, 10, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create flow field: {err}"));
    // Add static top/bottom walls leaving a corridor at y = 2..=7.
    for x in 0..16 {
        assert!(flow_field.set_cost(GridCoord::new(x, 0), IMPASSABLE_CELL));
        assert!(flow_field.set_cost(GridCoord::new(x, 1), IMPASSABLE_CELL));
        assert!(flow_field.set_cost(GridCoord::new(x, 8), IMPASSABLE_CELL));
        assert!(flow_field.set_cost(GridCoord::new(x, 9), IMPASSABLE_CELL));
    }

    let static_grid = StaticNavGrid::from_flow_field(&flow_field)
        .unwrap_or_else(|err| panic!("failed to import flow field: {err}"));
    let mut planner = PathInvalidationPlanner::new(static_grid, 0.05)
        .with_local_splice_padding(1)
        .with_diagonal_movement(true);
    let mut registry = DynamicObstacleRegistry::new();

    // Plan initial straight path along y = 4.5 from x = 1.5 to x = 14.5.
    let initial = planner
        .plan_path(Vec2::new(1.5, 4.5), Vec2::new(14.5, 4.5), &registry)
        .unwrap_or_else(|err| panic!("initial plan failed: {err}"));
    assert_eq!(initial.mode, ReplanMode::GlobalReplan);
    assert_eq!(initial.grid_path.first(), Some(&GridCoord::new(1, 4)));
    assert_eq!(initial.grid_path.last(), Some(&GridCoord::new(14, 4)));

    // Unchanged check with no obstacles.
    let unchanged = planner
        .replan_if_invalidated(&initial.path, &registry, None)
        .unwrap_or_else(|err| panic!("unchanged check failed: {err}"));
    assert_eq!(unchanged.mode, ReplanMode::Unchanged);
    assert_eq!(unchanged.path, initial.path);

    // Place an AABB obstacle across x in [7.1, 8.9], y in [3.1, 5.9] blocking the middle of the path.
    let barrier_id = DynamicObstacleId::new(100);
    let _ = registry.upsert(
        barrier_id,
        DynamicObstacleShape::aabb(Vec2::new(7.1, 3.1), Vec2::new(8.9, 5.9)),
    );
    let batch = registry.take_pending_changes();

    let detoured = planner
        .replan_if_invalidated(&initial.path, &registry, Some(&batch))
        .unwrap_or_else(|err| panic!("detour replan failed: {err}"));
    assert!(matches!(
        detoured.mode,
        ReplanMode::LocalSplice | ReplanMode::GlobalReplan
    ));
    assert!(detoured.report.invalidated);
    assert_eq!(detoured.report.hit_obstacle_ids, vec![barrier_id]);
    assert_eq!(detoured.grid_path.first(), Some(&GridCoord::new(1, 4)));
    assert_eq!(detoured.grid_path.last(), Some(&GridCoord::new(14, 4)));

    // Verify none of the detoured path segments intersect the dynamic barrier.
    let barrier_shape = registry
        .get(barrier_id)
        .unwrap_or_else(|| panic!("barrier missing"))
        .shape;
    for seg in detoured.path.windows(2) {
        assert!(
            !barrier_shape.intersects_segment(seg[0], seg[1], 0.05),
            "detoured segment {:?} -> {:?} should not intersect barrier",
            seg[0],
            seg[1]
        );
    }

    // Completely seal the corridor at x in [7.1, 8.9], y in [2.0, 8.0] -> explicit NoPathFound error, zero panic.
    let seal_id = DynamicObstacleId::new(101);
    let _ = registry.upsert(
        seal_id,
        DynamicObstacleShape::aabb(Vec2::new(7.1, 2.0), Vec2::new(8.9, 8.0)),
    );
    let seal_batch = registry.take_pending_changes();

    let sealed_result = planner.replan_if_invalidated(&detoured.path, &registry, Some(&seal_batch));
    assert_eq!(
        sealed_result,
        Err(DynamicObstacleError::NoPathFound {
            start: GridCoord::new(1, 4),
            goal: GridCoord::new(14, 4),
        })
    );

    // Disable the sealing obstacle -> path becomes navigable again.
    let _ = registry
        .set_enabled(seal_id, false)
        .unwrap_or_else(|err| panic!("disable failed: {err}"));
    let reopen_batch = registry.take_pending_changes();
    let reopened = planner
        .replan_if_invalidated(&detoured.path, &registry, Some(&reopen_batch))
        .unwrap_or_else(|err| panic!("reopen replan failed: {err}"));
    assert_eq!(reopened.grid_path.first(), Some(&GridCoord::new(1, 4)));
    assert_eq!(reopened.grid_path.last(), Some(&GridCoord::new(14, 4)));
}

#[test]
fn wf1_nav03_sanitizes_non_finite_inputs_dual_run_hash_identical_and_pie_reset_clean() {
    let run_scenario = || -> ([u8; 32], [u8; 32], [u8; 32], Vec<Vec2>) {
        let grid = StaticNavGrid::new(14, 14, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("grid init failed: {err}"));
        let mut planner = PathInvalidationPlanner::new(grid, f32::NAN);
        assert_eq!(planner.agent_clearance(), 0.0);
        planner.set_agent_clearance(-3.0);
        assert_eq!(planner.agent_clearance(), 0.0);
        planner.set_agent_clearance(0.1);

        let mut reg = DynamicObstacleRegistry::new();
        // Insert in non-sorted ID order and include non-finite floats to verify sanitization + BTreeMap determinism.
        let _ = reg.upsert(
            DynamicObstacleId::new(9),
            DynamicObstacleShape::circle(Vec2::new(f32::NAN, f32::INFINITY), f32::NEG_INFINITY),
        );
        let _ = reg.upsert(
            DynamicObstacleId::new(3),
            DynamicObstacleShape::aabb(Vec2::new(6.1, 4.1), Vec2::new(7.9, 8.9)),
        );
        let _ = reg.upsert(
            DynamicObstacleId::new(5),
            DynamicObstacleShape::circle(Vec2::new(4.5, 6.5), 0.75),
        );

        let initial = planner
            .plan_path(Vec2::new(1.5, 6.5), Vec2::new(12.5, 6.5), &reg)
            .unwrap_or_else(|err| panic!("plan failed: {err}"));
        let _ = reg.update(
            DynamicObstacleId::new(5),
            DynamicObstacleShape::circle(Vec2::new(9.5, 6.5), 0.8),
        );
        let batch = reg.take_pending_changes();
        let replanned = planner
            .replan_if_invalidated(&initial.path, &reg, Some(&batch))
            .unwrap_or_else(|err| panic!("replan failed: {err}"));

        (
            reg.state_hash(),
            planner.state_hash(),
            replanned.state_hash,
            replanned.path,
        )
    };

    let (reg_hash_a, planner_hash_a, outcome_hash_a, path_a) = run_scenario();
    let (reg_hash_b, planner_hash_b, outcome_hash_b, path_b) = run_scenario();

    assert_eq!(reg_hash_a, reg_hash_b);
    assert_eq!(planner_hash_a, planner_hash_b);
    assert_eq!(outcome_hash_a, outcome_hash_b);
    assert_eq!(path_a.len(), path_b.len());
    for (pa, pb) in path_a.iter().zip(path_b.iter()) {
        assert_eq!(pa.x.to_bits(), pb.x.to_bits());
        assert_eq!(pa.y.to_bits(), pb.y.to_bits());
    }

    // Verify non-finite waypoints return clean errors without panic.
    let grid = StaticNavGrid::new(8, 8, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("grid init failed: {err}"));
    let mut planner = PathInvalidationPlanner::new(grid, 0.1);
    let mut reg = DynamicObstacleRegistry::new();

    assert!(matches!(
        planner.plan_path(Vec2::new(f32::NAN, 1.0), Vec2::new(5.0, 5.0), &reg),
        Err(DynamicObstacleError::InvalidWaypoint { index: 0, .. })
    ));
    assert!(matches!(
        planner.replan_if_invalidated(&[Vec2::new(1.0, 1.0)], &reg, None),
        Err(DynamicObstacleError::PathTooShort { len: 1 })
    ));
    assert!(matches!(
        planner.replan_if_invalidated(
            &[Vec2::new(1.0, 1.0), Vec2::new(f32::INFINITY, 2.0)],
            &reg,
            None
        ),
        Err(DynamicObstacleError::InvalidWaypoint { index: 1, .. })
    ));

    // Verify PIE snapshot / reset / restore isolation with zero residual state.
    assert_eq!(
        reg.participant_name(),
        "unbound_engine_nav::dynamic_obstacle::registry"
    );
    assert_eq!(
        planner.participant_name(),
        "unbound_engine_nav::dynamic_obstacle::planner"
    );

    let fresh_reg_hash = reg.state_hash();
    let fresh_planner_hash = planner.state_hash();

    let _ = reg.upsert(
        DynamicObstacleId::new(1),
        DynamicObstacleShape::circle(Vec2::new(3.5, 3.5), 0.5),
    );
    let _ = planner
        .plan_path(Vec2::new(0.5, 0.5), Vec2::new(6.5, 6.5), &reg)
        .unwrap_or_else(|err| panic!("plan failed: {err}"));

    let pre_pie_reg_hash = reg.state_hash();
    let pre_pie_planner_hash = planner.state_hash();
    assert_ne!(pre_pie_reg_hash, fresh_reg_hash);
    assert_ne!(pre_pie_planner_hash, fresh_planner_hash);

    reg.capture_pie_snapshot();
    planner.capture_pie_snapshot();

    let _ = reg.upsert(
        DynamicObstacleId::new(2),
        DynamicObstacleShape::aabb(Vec2::new(2.0, 2.0), Vec2::new(3.0, 3.0)),
    );
    let _ = planner
        .plan_path(Vec2::new(0.5, 0.5), Vec2::new(7.5, 7.5), &reg)
        .unwrap_or_else(|err| panic!("second plan failed: {err}"));
    assert_ne!(reg.state_hash(), pre_pie_reg_hash);
    assert_ne!(planner.state_hash(), pre_pie_planner_hash);

    reg.reset_pie_state();
    planner.reset_pie_state();
    assert!(reg.is_empty());
    assert_eq!(reg.revision(), 0);
    assert_eq!(planner.replan_count(), 0);
    assert_eq!(planner.last_replan_revision(), 0);
    assert_eq!(reg.state_hash(), fresh_reg_hash);
    assert_eq!(planner.state_hash(), fresh_planner_hash);

    reg.restore_pie_snapshot();
    planner.restore_pie_snapshot();
    assert_eq!(reg.state_hash(), pre_pie_reg_hash);
    assert_eq!(planner.state_hash(), pre_pie_planner_hash);
}
