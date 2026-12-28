use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;
use unbound_engine_nav::{
    CARDINAL_COST, DIAGONAL_COST, DirtyRegion, FlowFieldGrid, GridCoord, MAX_NAV_AREA_ID,
    MAX_NAV_AREAS, NAV_AREA_COST_IMPASSABLE, NAV_AREA_COST_UNIT, NavAreaCostTable, NavAreaError,
    NavAreaGrid, NavAreaId, NavAreaMask,
};

use super::measure_thread_allocations;

#[test]
fn wf1_nav_area_grid_aligns_with_flow_field_and_enforces_mask_passability() {
    let flow_field = FlowFieldGrid::new(32, 24, Vec2::new(-8.0, 4.0), 0.5)
        .unwrap_or_else(|err| panic!("failed to create flow field: {err}"));
    let mut area_grid = NavAreaGrid::from_flow_field(&flow_field)
        .unwrap_or_else(|err| panic!("failed to create aligned area grid: {err}"));

    assert!(area_grid.is_aligned_with(&flow_field));
    assert_eq!(area_grid.width(), flow_field.width());
    assert_eq!(area_grid.height(), flow_field.height());
    assert_eq!(area_grid.cell_count(), 32 * 24);
    assert_eq!(area_grid.areas_slice().len(), 32 * 24);

    let road = NavAreaId::new(1).unwrap_or_else(|err| panic!("invalid road id: {err}"));
    let water = NavAreaId::new(2).unwrap_or_else(|err| panic!("invalid water id: {err}"));
    let hazard = NavAreaId::new(31).unwrap_or_else(|err| panic!("invalid hazard id: {err}"));

    assert_eq!(
        area_grid.fill_rect(GridCoord::new(4, 4), GridCoord::new(10, 8), road),
        35
    );
    assert_eq!(
        area_grid.dirty_region(),
        Some(DirtyRegion {
            min: GridCoord::new(4, 4),
            max_inclusive: GridCoord::new(10, 8),
        })
    );
    assert!(area_grid.take_dirty_region().is_some());
    assert!(!area_grid.is_dirty());

    let water_modified = area_grid.fill_circle(GridCoord::new(18, 12), 3, water);
    assert_eq!(water_modified, 29);
    assert_eq!(
        area_grid.dirty_region(),
        Some(DirtyRegion {
            min: GridCoord::new(15, 9),
            max_inclusive: GridCoord::new(21, 15),
        })
    );
    assert!(area_grid.set_area(GridCoord::new(0, 0), hazard));
    assert_eq!(
        area_grid.dirty_region(),
        Some(DirtyRegion {
            min: GridCoord::new(0, 0),
            max_inclusive: GridCoord::new(21, 15),
        })
    );

    assert!(area_grid.set_area_weight(road, 128));
    assert!(area_grid.set_area_weight(water, 640));
    assert!(area_grid.set_area_weight(hazard, 2048));

    let ground_agent = NavAreaMask::DEFAULT.with_area(road);
    let amphibious_agent = ground_agent.with_area(water);
    let fireproof_agent = NavAreaMask::ALL;

    assert!(area_grid.is_passable(GridCoord::new(5, 5), ground_agent));
    assert_eq!(
        area_grid.traversal_cost(GridCoord::new(5, 5), ground_agent),
        Some(128)
    );
    assert_eq!(
        area_grid.scaled_traversal_cost(GridCoord::new(5, 5), ground_agent, CARDINAL_COST),
        Some(5)
    );

    assert!(!area_grid.is_passable(GridCoord::new(18, 12), ground_agent));
    assert_eq!(
        area_grid.traversal_cost(GridCoord::new(18, 12), ground_agent),
        None
    );
    assert!(area_grid.is_passable(GridCoord::new(18, 12), amphibious_agent));
    assert_eq!(
        area_grid.traversal_cost(GridCoord::new(18, 12), amphibious_agent),
        Some(640)
    );
    assert_eq!(
        area_grid.scaled_traversal_cost(GridCoord::new(18, 12), amphibious_agent, DIAGONAL_COST),
        Some(35)
    );

    assert!(area_grid.is_passable(GridCoord::new(0, 0), fireproof_agent));
    assert_eq!(
        area_grid.traversal_cost(GridCoord::new(0, 0), fireproof_agent),
        Some(2048)
    );

    assert!(area_grid.set_area_impassable(hazard));
    assert!(!area_grid.is_passable(GridCoord::new(0, 0), fireproof_agent));
    assert_eq!(
        area_grid.traversal_cost(GridCoord::new(0, 0), fireproof_agent),
        None
    );

    assert!(!area_grid.is_passable(GridCoord::new(99, 99), NavAreaMask::ALL));
    assert_eq!(
        area_grid.traversal_cost(GridCoord::new(99, 99), NavAreaMask::ALL),
        None
    );
}

#[test]
fn wf1_nav_area_cost_table_dynamic_weights_and_external_table_queries() {
    let mut grid = NavAreaGrid::new(12, 12, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create area grid: {err}"));
    let swamp = NavAreaId::new(7).unwrap_or_else(|err| panic!("invalid swamp id: {err}"));
    assert_eq!(grid.fill_circle(GridCoord::new(6, 6), 2, swamp), 13);

    let mut custom_table = NavAreaCostTable::new();
    assert_eq!(custom_table.weights().len(), MAX_NAV_AREAS);
    assert_eq!(custom_table.weight(swamp), NAV_AREA_COST_UNIT);
    assert!(custom_table.set_weight(swamp, 1024));
    assert_eq!(
        grid.traversal_cost_with_table(GridCoord::new(6, 6), NavAreaMask::ALL, &custom_table),
        Some(1024)
    );
    assert_eq!(
        grid.traversal_cost(GridCoord::new(6, 6), NavAreaMask::ALL),
        Some(u32::from(NAV_AREA_COST_UNIT))
    );

    assert_eq!(
        custom_table.add_weight_saturating(swamp, u16::MAX),
        u16::MAX
    );
    assert_eq!(
        custom_table.scale_base_cost(swamp, NavAreaMask::ALL, u32::MAX),
        Some(u32::MAX)
    );
    assert!(custom_table.set_impassable(swamp));
    assert!(!grid.is_passable_with_table(GridCoord::new(6, 6), NavAreaMask::ALL, &custom_table));
}

#[test]
fn wf1_nav_area_grid_dual_run_determinism_pie_rollback_and_zero_alloc_steady_state() {
    let build_scene = || -> NavAreaGrid {
        let mut grid = NavAreaGrid::new(24, 24, Vec2::new(1.0, 2.0), 1.0)
            .unwrap_or_else(|err| panic!("failed to create area grid: {err}"));
        let mud = NavAreaId::new(3).unwrap_or_default();
        let bridge = NavAreaId::new(6).unwrap_or_default();
        let _ = grid.fill_rect(GridCoord::new(2, 2), GridCoord::new(18, 6), mud);
        let _ = grid.fill_circle(GridCoord::new(12, 12), 4, bridge);
        let _ = grid.set_area_weight(mud, 512);
        let _ = grid.set_area_weight(bridge, 192);
        grid
    };

    let mut grid_a = build_scene();
    let grid_b = build_scene();
    assert_eq!(grid_a.deterministic_hash(), grid_b.deterministic_hash());
    assert_eq!(grid_a.state_hash(), grid_b.state_hash());

    let pre_pie_det_hash = grid_a.deterministic_hash();
    let pre_pie_state_hash = grid_a.state_hash();
    assert_eq!(grid_a.participant_name(), "unbound_engine_nav::area_flags");
    grid_a.capture_pie_snapshot();

    let lava = NavAreaId::new(MAX_NAV_AREA_ID).unwrap_or_default();
    assert!(grid_a.fill_circle(GridCoord::new(12, 12), 5, lava) > 0);
    assert!(grid_a.set_area_weight(lava, NAV_AREA_COST_IMPASSABLE));
    assert_ne!(grid_a.deterministic_hash(), pre_pie_det_hash);
    assert_ne!(grid_a.state_hash(), pre_pie_state_hash);

    grid_a.reset_pie_state();
    assert_eq!(grid_a.revision(), 0);
    assert!(!grid_a.is_dirty());
    assert_eq!(grid_a.dirty_region(), None);
    assert_eq!(
        grid_a.area(GridCoord::new(12, 12)),
        Some(NavAreaId::DEFAULT)
    );
    assert_eq!(grid_a.cost_table().weight(lava), NAV_AREA_COST_UNIT);

    grid_a.restore_pie_snapshot();
    assert_eq!(grid_a.deterministic_hash(), pre_pie_det_hash);
    assert_eq!(grid_a.state_hash(), pre_pie_state_hash);

    let mud = NavAreaId::new(3).unwrap_or_default();
    let bridge = NavAreaId::new(6).unwrap_or_default();
    let agent_mask = NavAreaMask::DEFAULT.with_area(mud).with_area(bridge);
    let allocs = measure_thread_allocations(|| {
        let _ = grid_a.fill_rect(GridCoord::new(1, 1), GridCoord::new(5, 5), mud);
        let _ = grid_a.fill_circle(GridCoord::new(14, 14), 3, bridge);
        let _ = grid_a.set_area_weight(mud, 384);
        let _ = grid_a.is_passable(GridCoord::new(14, 14), agent_mask);
        let _ = grid_a.traversal_cost(GridCoord::new(14, 14), agent_mask);
        let _ = grid_a.take_dirty_region();
    });
    assert_eq!(
        allocs, 0,
        "steady-state NavAreaGrid batch writes and queries must perform 0 heap allocations"
    );
}

#[test]
fn wf1_nav_area_grid_rejects_malformed_inputs_without_panic() {
    assert!(matches!(
        NavAreaId::new(32),
        Err(NavAreaError::InvalidAreaId(32))
    ));
    assert!(matches!(
        NavAreaGrid::new(0, 8, Vec2::ZERO, 1.0),
        Err(NavAreaError::InvalidDimensions { .. })
    ));
    assert!(matches!(
        NavAreaGrid::new(8, 8, Vec2::ZERO, f32::NAN),
        Err(NavAreaError::InvalidCellSize(_))
    ));
    assert!(matches!(
        NavAreaGrid::new(8, 8, Vec2::new(f32::INFINITY, 0.0), 1.0),
        Err(NavAreaError::InvalidOrigin(_))
    ));
    assert!(matches!(
        NavAreaGrid::new(2048, 2048, Vec2::ZERO, 1.0),
        Err(NavAreaError::GridTooLarge { .. })
    ));

    let mut grid = NavAreaGrid::new(8, 8, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create area grid: {err}"));
    let area = NavAreaId::new(1).unwrap_or_default();
    assert!(!grid.set_area(GridCoord::new(100, 100), area));
    assert_eq!(
        grid.fill_rect(GridCoord::new(50, 50), GridCoord::new(60, 60), area),
        0
    );
    assert_eq!(grid.fill_circle(GridCoord::new(50, 50), 2, area), 0);
    assert_eq!(grid.world_to_grid(Vec2::new(f32::NAN, 1.0)), None);
    assert_eq!(grid.grid_to_world_center(GridCoord::new(8, 0)), None);
}
