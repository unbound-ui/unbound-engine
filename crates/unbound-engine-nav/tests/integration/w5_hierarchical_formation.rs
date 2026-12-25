//! Wave-5 导航子系统集成压测与回归套件。
//!
//! 覆盖：
//! - 大规模网格（96x96）动态障碍割裂与局部脏块刷新重连：连通性查询与完整 FlowField 寻路 100% 一致
//! - 分层区域连通图双跑逐比特确定性与黄金哈希向后兼容
//! - 楔形/方阵/圆形编队槽位无重叠、靠墙/障碍边界安全投影与连通分量隔离
//! - NaN/±Inf/负间距/零人数/全阻塞网格等畸形输入全零 panic 清洗
//! - 200 单位编队行军双跑逐比特确定性与 `PieParticipant` PIE 复位零残留

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec2;
use unbound_engine_core::spatial::{
    CircleBody, SpatialHashGrid, solve_circle_separations_with_scratch,
};
use unbound_engine_nav::{
    DirtyRegion, FlowFieldGrid, FormationConfig, FormationPattern, FormationPlanner, GridCoord,
    HierarchicalRegionGraph, allocate_formation_slots, assign_units_to_slots_deterministic,
    generate_formation_offsets,
};

fn canonical_f32_bits(v: f32) -> u32 {
    if v == 0.0 {
        0.0_f32.to_bits()
    } else {
        v.to_bits()
    }
}

fn assert_connectivity_matches_full_flow_field(
    grid: &mut FlowFieldGrid,
    graph: &HierarchicalRegionGraph,
    goal: GridCoord,
) {
    grid.set_goals(&[goal]);
    grid.rebuild();
    for y in 0..grid.height() {
        for x in 0..grid.width() {
            let coord = GridCoord::new(x, y);
            let expected = grid.is_reachable(coord);
            let actual = graph.are_connected(goal, coord);
            assert_eq!(
                actual, expected,
                "connectivity mismatch for goal {goal:?} -> coord {coord:?}: graph={actual}, flow_field={expected}"
            );
        }
    }
}

#[test]
fn large_grid_dynamic_obstacle_split_and_reconnect_matches_flow_field_100_percent() {
    let mut grid = FlowFieldGrid::new(96, 96, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create 96x96 grid: {err}"));
    let mut graph = HierarchicalRegionGraph::from_grid(&grid, 16)
        .unwrap_or_else(|err| panic!("failed to build hierarchical region graph: {err}"));

    assert_eq!(graph.chunks_x(), 6);
    assert_eq!(graph.chunks_y(), 6);
    assert_eq!(graph.component_count(), 1);

    let q_goals = [
        GridCoord::new(10, 10),
        GridCoord::new(80, 10),
        GridCoord::new(10, 80),
        GridCoord::new(80, 80),
    ];
    assert_connectivity_matches_full_flow_field(&mut grid, &graph, q_goals[0]);

    // 阶段 1：插入十字动态障碍墙，将 96x96 网格完全割裂为 4 个互不连通的象限。
    assert!(grid.apply_dynamic_obstacle_rect(GridCoord::new(47, 0), GridCoord::new(47, 95), true));
    let _ = graph
        .refresh_dirty_region(
            &grid,
            DirtyRegion {
                min: GridCoord::new(47, 0),
                max_inclusive: GridCoord::new(47, 95),
            },
        )
        .unwrap_or_else(|err| panic!("vertical wall refresh failed: {err}"));
    assert!(
        graph.last_refreshed_chunks() <= 6,
        "vertical wall should only refresh one column of chunks, got {}",
        graph.last_refreshed_chunks()
    );
    assert_eq!(graph.component_count(), 2);

    assert!(grid.apply_dynamic_obstacle_rect(GridCoord::new(0, 47), GridCoord::new(95, 47), true));
    let _ = graph
        .refresh_dirty_region(
            &grid,
            DirtyRegion {
                min: GridCoord::new(0, 47),
                max_inclusive: GridCoord::new(95, 47),
            },
        )
        .unwrap_or_else(|err| panic!("horizontal wall refresh failed: {err}"));
    assert_eq!(graph.component_count(), 4);

    // 验证局部刷新后的缓存哈希与全新全量构建 100% 一致。
    let fresh_split = HierarchicalRegionGraph::from_grid(&grid, 16)
        .unwrap_or_else(|err| panic!("fresh split build failed: {err}"));
    assert_eq!(graph.deterministic_hash(), fresh_split.deterministic_hash());

    // 针对 4 个象限分别执行完整 FlowField 寻路，逐格校验 9,216 格 100% 一致。
    for &goal in &q_goals {
        assert_connectivity_matches_full_flow_field(&mut grid, &graph, goal);
    }

    // 阶段 2：逐一打开 1 格窄门，仅刷新局部单块并验证连通分量逐步合并为 3 -> 2 -> 1。
    let breaches = [
        (GridCoord::new(47, 20), 3_usize),
        (GridCoord::new(20, 47), 2_usize),
        (GridCoord::new(75, 47), 1_usize),
    ];
    for (door, expected_components) in breaches {
        assert!(grid.apply_dynamic_obstacle_rect(door, door, false));
        let refreshed = graph
            .refresh_dirty_region(&grid, DirtyRegion::single(door))
            .unwrap_or_else(|err| panic!("doorway refresh failed: {err}"));
        assert_eq!(
            refreshed, 1,
            "single-cell doorway should refresh only 1 chunk"
        );
        assert_eq!(graph.component_count(), expected_components);

        let fresh = HierarchicalRegionGraph::from_grid(&grid, 16)
            .unwrap_or_else(|err| panic!("fresh reconnect build failed: {err}"));
        assert_eq!(graph.deterministic_hash(), fresh.deterministic_hash());
        assert_connectivity_matches_full_flow_field(&mut grid, &graph, q_goals[0]);
    }
}

#[test]
fn hierarchical_region_graph_dual_run_bit_exact_determinism() {
    let run_scenario = || -> ([u8; 32], [u8; 32], [u8; 32], usize, usize) {
        let mut grid = FlowFieldGrid::new(64, 64, Vec2::new(-10.0, 5.0), 1.5)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
        let mut graph = HierarchicalRegionGraph::from_grid(&grid, 8)
            .unwrap_or_else(|err| panic!("failed to build graph: {err}"));

        // 动态构造多道交错障碍与缺口。
        let ops = [
            (GridCoord::new(20, 0), GridCoord::new(20, 63), true),
            (GridCoord::new(40, 0), GridCoord::new(40, 63), true),
            (GridCoord::new(0, 32), GridCoord::new(63, 32), true),
            (GridCoord::new(20, 12), GridCoord::new(20, 13), false),
            (GridCoord::new(40, 50), GridCoord::new(40, 50), false),
            (GridCoord::new(30, 32), GridCoord::new(31, 32), false),
        ];
        for (min, max_inc, blocked) in ops {
            let _ = grid.apply_dynamic_obstacle_rect(min, max_inc, blocked);
            let _ = graph
                .refresh_dirty_region(
                    &grid,
                    DirtyRegion {
                        min,
                        max_inclusive: max_inc,
                    },
                )
                .unwrap_or_else(|err| panic!("dirty refresh failed: {err}"));
        }

        let adj = graph.abstract_adjacency();
        let mut adj_hasher = blake3::Hasher::new();
        for (node, neighbors) in &adj {
            adj_hasher.update(&node.to_le_bytes());
            adj_hasher.update(&(neighbors.len() as u64).to_le_bytes());
            for nb in neighbors {
                adj_hasher.update(&nb.to_le_bytes());
            }
        }
        (
            graph.deterministic_hash(),
            graph.state_hash(),
            *adj_hasher.finalize().as_bytes(),
            graph.component_count(),
            graph.portal_edge_count(),
        )
    };

    let run_a = run_scenario();
    let run_b = run_scenario();
    assert_eq!(run_a, run_b);
}

#[test]
fn formation_patterns_non_overlapping_and_wall_safe_projection() {
    let mut grid = FlowFieldGrid::new(64, 64, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));

    // 右侧构造完全封闭的隔离房间（x >= 50），验证编队投影绝不跨墙泄漏到不可达区域。
    grid.fill_rect_blocked(GridCoord::new(49, 0), GridCoord::new(49, 63), true);
    // 在锚点附近构造 L 型障碍墙，迫使靠墙槽位发生安全投影与墙边留白。
    grid.fill_rect_blocked(GridCoord::new(40, 26), GridCoord::new(48, 28), true);
    grid.fill_rect_blocked(GridCoord::new(40, 36), GridCoord::new(48, 38), true);

    let graph = HierarchicalRegionGraph::from_grid(&grid, 16)
        .unwrap_or_else(|err| panic!("failed to build graph: {err}"));
    assert_eq!(graph.component_count(), 2);

    let unit_radius = 0.35_f32;
    let min_sep = 2.0 * unit_radius;
    let wall_margin = unit_radius.min(grid.cell_size() * 0.45);
    let anchor = Vec2::new(47.2, 32.5); // 紧邻右侧隔离墙与上下障碍之间
    let anchor_coord = grid
        .world_to_grid(anchor)
        .unwrap_or_else(|| panic!("anchor should be in bounds"));

    let patterns = [
        FormationPattern::Wedge,
        FormationPattern::Grid { columns: 8 },
        FormationPattern::Grid { columns: 0 },
        FormationPattern::Circle,
    ];

    let mut planner = FormationPlanner::new();
    for pattern in patterns {
        let cfg = FormationConfig {
            pattern,
            spacing: 1.25,
            unit_radius,
            max_projection_radius_cells: 24,
            enforce_connectivity_to_anchor: true,
        };
        let slots = planner.allocate_slots(&grid, Some(&graph), anchor, Vec2::X, 48, cfg);
        assert_eq!(
            slots.len(),
            48,
            "pattern {pattern:?} should allocate all 48 slots"
        );
        assert!(
            slots.iter().any(|s| s.projected),
            "pattern {pattern:?} near wall should trigger obstacle projection"
        );

        for (i, slot) in slots.iter().enumerate() {
            assert!(slot.world_pos.is_finite());
            assert!(grid.is_walkable(slot.grid_coord));
            assert!(
                graph.are_connected(anchor_coord, slot.grid_coord),
                "slot {i} leaked into disconnected region: {:?}",
                slot.grid_coord
            );

            // 检查靠障碍/边界安全留白。
            let c = slot.grid_coord;
            let cell_min_x = c.x as f32;
            let cell_max_x = cell_min_x + 1.0;
            let cell_min_y = c.y as f32;
            let cell_max_y = cell_min_y + 1.0;
            if c.x + 1 >= grid.width() || !grid.is_walkable(GridCoord::new(c.x + 1, c.y)) {
                assert!(
                    slot.world_pos.x <= cell_max_x - wall_margin + 1e-4,
                    "slot {i} too close to right wall: x={}, max_allowed={}",
                    slot.world_pos.x,
                    cell_max_x - wall_margin
                );
            }
            if c.x == 0 || !grid.is_walkable(GridCoord::new(c.x - 1, c.y)) {
                assert!(
                    slot.world_pos.x >= cell_min_x + wall_margin - 1e-4,
                    "slot {i} too close to left wall"
                );
            }
            if c.y + 1 >= grid.height() || !grid.is_walkable(GridCoord::new(c.x, c.y + 1)) {
                assert!(
                    slot.world_pos.y <= cell_max_y - wall_margin + 1e-4,
                    "slot {i} too close to top wall"
                );
            }
            if c.y == 0 || !grid.is_walkable(GridCoord::new(c.x, c.y - 1)) {
                assert!(
                    slot.world_pos.y >= cell_min_y + wall_margin - 1e-4,
                    "slot {i} too close to bottom wall"
                );
            }

            // 严格验证两两槽位无重叠。
            for (j, other) in slots.iter().enumerate().skip(i + 1) {
                let dist = slot.world_pos.distance(other.world_pos);
                assert!(
                    dist >= min_sep - 1e-4,
                    "pattern {pattern:?} slots {i} and {j} overlap: dist={dist} < min_sep={min_sep}"
                );
            }
        }
    }
}

#[test]
fn formation_malformed_inputs_zero_panic_sanitization() {
    let mut grid = FlowFieldGrid::new(24, 24, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
    let graph = HierarchicalRegionGraph::from_grid(&grid, 8)
        .unwrap_or_else(|err| panic!("failed to build graph: {err}"));

    // 畸形偏移生成。
    for pattern in [
        FormationPattern::Wedge,
        FormationPattern::Grid { columns: 0 },
        FormationPattern::Circle,
    ] {
        assert!(generate_formation_offsets(pattern, 0, f32::NAN, Vec2::ZERO).is_empty());
        for bad_spacing in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -4.0] {
            let offsets = generate_formation_offsets(
                pattern,
                16,
                bad_spacing,
                Vec2::new(f32::NAN, f32::NEG_INFINITY),
            );
            assert_eq!(offsets.len(), 16);
            assert!(offsets.iter().all(|v| v.is_finite()));
        }
    }

    // 畸形锚点、朝向、半径与间距分配。
    let malformed_cfg = FormationConfig {
        pattern: FormationPattern::Circle,
        spacing: -10.0,
        unit_radius: f32::NAN,
        max_projection_radius_cells: 0,
        enforce_connectivity_to_anchor: true,
    };
    let slots = allocate_formation_slots(
        &grid,
        Some(&graph),
        Vec2::new(f32::NEG_INFINITY, f32::NAN),
        Vec2::ZERO,
        20,
        malformed_cfg,
    );
    assert_eq!(slots.len(), 20);
    assert!(
        slots
            .iter()
            .all(|s| s.world_pos.is_finite() && grid.is_walkable(s.grid_coord))
    );

    // 含 NaN/Inf 的单位位置分配槽位不 panic。
    let unit_positions = [
        Vec2::new(f32::NAN, 1.0),
        Vec2::new(5.0, 5.0),
        Vec2::new(f32::INFINITY, 2.0),
        Vec2::new(6.0, 6.0),
    ];
    let assigned = assign_units_to_slots_deterministic(&unit_positions, &slots);
    assert_eq!(assigned.len(), 4);
    assert_eq!(assigned[0], None);
    assert!(assigned[1].is_some());
    assert_eq!(assigned[2], None);
    assert!(assigned[3].is_some());
    assert_ne!(assigned[1], assigned[3]);

    // 畸形世界坐标连通性查询安全返回 false。
    assert!(!graph.are_world_points_connected(
        &grid,
        Vec2::new(f32::NAN, 1.0),
        Vec2::new(5.0, 5.0)
    ));
    assert!(!graph.are_world_points_connected(
        &grid,
        Vec2::new(5.0, 5.0),
        Vec2::new(f32::INFINITY, 5.0)
    ));

    // 全阻塞网格安全返回空槽位列表。
    grid.fill_rect_blocked(GridCoord::new(0, 0), GridCoord::new(23, 23), true);
    let blocked_slots = allocate_formation_slots(
        &grid,
        None,
        Vec2::new(12.0, 12.0),
        Vec2::Y,
        10,
        FormationConfig::default(),
    );
    assert!(blocked_slots.is_empty());
}

#[test]
fn formation_march_200_units_deterministic_and_non_overlapping() {
    let run_march = || -> ([u8; 32], [u8; 32], f32, f32) {
        let mut grid = FlowFieldGrid::new(96, 96, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create 96x96 arena: {err}"));

        // 场中央放置两根障碍柱与右侧边界墙，检验 200 单位绕障编队行军与靠墙安全投影。
        grid.fill_rect_blocked(GridCoord::new(42, 24), GridCoord::new(46, 40), true);
        grid.fill_rect_blocked(GridCoord::new(42, 54), GridCoord::new(46, 70), true);
        grid.fill_rect_blocked(GridCoord::new(92, 0), GridCoord::new(95, 95), true);

        let graph = HierarchicalRegionGraph::from_grid(&grid, 16)
            .unwrap_or_else(|err| panic!("failed to build region graph: {err}"));

        let dest_anchor = Vec2::new(88.5, 48.0);
        let dest_coord = grid
            .world_to_grid(dest_anchor)
            .unwrap_or_else(|| panic!("dest anchor should be in bounds"));
        grid.set_goals(&[dest_coord]);
        grid.rebuild();

        let unit_count = 200_usize;
        let unit_radius = 0.32_f32;
        let min_sep = 2.0 * unit_radius;
        let mut planner = FormationPlanner::new();
        let slots = planner
            .allocate_slots(
                &grid,
                Some(&graph),
                dest_anchor,
                Vec2::X,
                unit_count,
                FormationConfig {
                    pattern: FormationPattern::Grid { columns: 15 },
                    spacing: 1.2,
                    unit_radius,
                    max_projection_radius_cells: 32,
                    enforce_connectivity_to_anchor: true,
                },
            )
            .to_vec();
        assert_eq!(slots.len(), unit_count);

        // 校验 200 个目标槽位全部可行走、与终点连通且两两无重叠。
        for (i, slot) in slots.iter().enumerate() {
            assert!(slot.world_pos.is_finite());
            assert!(grid.is_walkable(slot.grid_coord));
            assert!(graph.are_connected(dest_coord, slot.grid_coord));
            for other in slots.iter().skip(i + 1) {
                assert!(
                    slot.world_pos.distance(other.world_pos) >= min_sep - 1e-4,
                    "200-unit formation slots must not overlap"
                );
            }
        }

        // 在左侧起点生成 200 个单位并执行确定性一对一槽位指派。
        let start_positions: Vec<Vec2> = (0..unit_count)
            .map(|i| {
                let row = i / 20;
                let col = i % 20;
                Vec2::new(6.0 + col as f32 * 1.1, 38.0 + row as f32 * 1.1)
            })
            .collect();
        let assignments = assign_units_to_slots_deterministic(&start_positions, &slots);
        assert!(assignments.iter().all(Option::is_some));

        let mut bodies: Vec<CircleBody> = start_positions
            .iter()
            .enumerate()
            .map(|(i, &pos)| CircleBody {
                id: i as u64,
                position: pos,
                radius: unit_radius,
            })
            .collect();

        let initial_avg_dist: f32 = bodies
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let slot_idx = assignments[i].unwrap_or(0);
                b.position.distance(slots[slot_idx].world_pos)
            })
            .sum::<f32>()
            / unit_count as f32;

        let mut spatial_grid = SpatialHashGrid::new(2.0);
        let mut query_scratch = Vec::with_capacity(64);
        let mut offsets_scratch = Vec::with_capacity(unit_count);
        let dt = 1.0_f32 / 30.0;
        let move_speed = 9.0_f32;

        for _tick in 0..180 {
            for (i, body) in bodies.iter_mut().enumerate() {
                let slot_idx = assignments[i].unwrap_or(0);
                let target = slots[slot_idx].world_pos;
                let to_target = target - body.position;
                let dist = to_target.length();
                let desired_dir = if dist < 6.0 {
                    to_target.normalize_or_zero()
                } else {
                    let flow = grid.sample_flow_vec2(body.position);
                    if flow.length_squared() > 1e-6 {
                        flow
                    } else {
                        to_target.normalize_or_zero()
                    }
                };
                let step = desired_dir * (move_speed * dt).min(dist);
                let next_pos = body.position + step;
                if grid
                    .world_to_grid(next_pos)
                    .is_some_and(|c| grid.is_walkable(c))
                {
                    body.position = next_pos;
                }
            }

            solve_circle_separations_with_scratch(
                &mut bodies,
                &mut spatial_grid,
                &mut query_scratch,
                &mut offsets_scratch,
                unit_radius,
                0.5,
            );
        }

        let final_avg_dist: f32 = bodies
            .iter()
            .enumerate()
            .map(|(i, b)| {
                assert!(b.position.is_finite());
                let slot_idx = assignments[i].unwrap_or(0);
                b.position.distance(slots[slot_idx].world_pos)
            })
            .sum::<f32>()
            / unit_count as f32;

        let mut pos_hasher = blake3::Hasher::new();
        for body in &bodies {
            pos_hasher.update(&body.id.to_le_bytes());
            pos_hasher.update(&canonical_f32_bits(body.position.x).to_le_bytes());
            pos_hasher.update(&canonical_f32_bits(body.position.y).to_le_bytes());
        }

        (
            planner.state_hash(),
            *pos_hasher.finalize().as_bytes(),
            initial_avg_dist,
            final_avg_dist,
        )
    };

    let (slots_hash_a, pos_hash_a, init_dist, final_dist) = run_march();
    let (slots_hash_b, pos_hash_b, _, _) = run_march();

    assert_eq!(slots_hash_a, slots_hash_b);
    assert_eq!(pos_hash_a, pos_hash_b);
    assert!(
        final_dist < init_dist * 0.5,
        "200-unit formation should make clear progress toward slots: init={init_dist}, final={final_dist}"
    );
}

#[test]
fn pie_roundtrip_zero_residual_for_region_graph_and_formation_planner() {
    let mut grid = FlowFieldGrid::new(48, 48, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
    grid.fill_rect_blocked(GridCoord::new(20, 0), GridCoord::new(20, 35), true);
    grid.set_goals(&[GridCoord::new(40, 40)]);
    grid.rebuild();

    let mut graph = HierarchicalRegionGraph::from_grid(&grid, 16)
        .unwrap_or_else(|err| panic!("failed to build graph: {err}"));
    let mut planner = FormationPlanner::new();
    let _ = planner.allocate_slots(
        &grid,
        Some(&graph),
        Vec2::new(10.0, 10.0),
        Vec2::Y,
        24,
        FormationConfig {
            pattern: FormationPattern::Wedge,
            spacing: 1.2,
            unit_radius: 0.35,
            max_projection_radius_cells: 16,
            enforce_connectivity_to_anchor: true,
        },
    );

    let pre_grid_hash = grid.state_hash();
    let pre_graph_hash = graph.state_hash();
    let pre_planner_hash = planner.state_hash();

    // 进入 PIE：捕获编辑态快照。
    grid.capture_pie_snapshot();
    graph.capture_pie_snapshot();
    planner.capture_pie_snapshot();

    // PIE 运行期间执行动态障碍割裂、局部刷新与 200 单位编队分配。
    grid.apply_dynamic_obstacle_rect(GridCoord::new(20, 36), GridCoord::new(20, 47), true);
    let _ = graph
        .refresh_from_grid_dirty(&grid)
        .unwrap_or_else(|err| panic!("pie refresh failed: {err}"));
    assert_eq!(graph.component_count(), 2);
    let _ = planner.allocate_slots(
        &grid,
        Some(&graph),
        Vec2::new(35.0, 35.0),
        Vec2::NEG_X,
        120,
        FormationConfig {
            pattern: FormationPattern::Circle,
            spacing: 1.1,
            unit_radius: 0.3,
            max_projection_radius_cells: 24,
            enforce_connectivity_to_anchor: true,
        },
    );
    assert_ne!(graph.state_hash(), pre_graph_hash);
    assert_ne!(planner.state_hash(), pre_planner_hash);

    // 退出 PIE：先复位再还原快照，校验零残留。
    grid.reset_pie_state();
    graph.reset_pie_state();
    planner.reset_pie_state();
    assert_eq!(graph.total_regions(), 0);
    assert_eq!(planner.last_slots().len(), 0);

    grid.restore_pie_snapshot();
    graph.restore_pie_snapshot();
    planner.restore_pie_snapshot();

    assert_eq!(grid.state_hash(), pre_grid_hash);
    assert_eq!(graph.state_hash(), pre_graph_hash);
    assert_eq!(planner.state_hash(), pre_planner_hash);
    assert_eq!(graph.component_count(), 1);
    assert_eq!(planner.last_slots().len(), 24);
}
