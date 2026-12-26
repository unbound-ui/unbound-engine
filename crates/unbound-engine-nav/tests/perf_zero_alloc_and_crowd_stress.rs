use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_core::spatial::{CircleBody, SpatialHashGrid};
use unbound_engine_nav::{
    AvoidanceAgent, AvoidanceScratch, CrowdFlowScratch, DeterministicLocalAvoidanceSolver,
    FlowFieldGrid, FormationConfig, FormationPattern, FormationPlanner, GridCoord,
    HierarchicalRegionGraph, LocalAvoidanceConfig, NavAgentConfig, NavMeshBakeConfig,
    NavMeshInputGeometry, NavRuntime, NavTileCoord, NavWorldBounds, ScheduledEntity,
    StaggeredScheduler, TiledNavMesh, TiledNavMeshConfig, assign_units_to_slots_deterministic_into,
    bake_navmesh, compute_crowd_velocities_into, generate_formation_offsets_into,
};

thread_local! {
    static COUNT_ALLOCS: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT_ALLOCS.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|count| {
                    count.set(count.get().saturating_add(1));
                });
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT_ALLOCS.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|count| {
                    count.set(count.get().saturating_add(1));
                });
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNT_ALLOCS.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|count| {
                    count.set(count.get().saturating_add(1));
                });
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

fn measure_thread_allocations<F: FnOnce()>(f: F) -> usize {
    ALLOC_COUNT.with(|c| c.set(0));
    COUNT_ALLOCS.with(|e| e.set(true));
    f();
    COUNT_ALLOCS.with(|e| e.set(false));
    ALLOC_COUNT.with(Cell::get)
}

#[inline]
fn canonical_f32_bits(value: f32) -> u32 {
    if value.is_nan() {
        0x7FC0_0000
    } else if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_unit_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) * (1.0 / ((1_u32 << 24) as f32))
    }
}

#[test]
fn zero_alloc_steady_state_flow_field_dirty_rebuild_and_sampling() {
    let mut grid = FlowFieldGrid::new(64, 64, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create 64x64 flow field: {err}"));
    grid.set_goals(&[GridCoord::new(58, 58), GridCoord::new(58, 6)]);
    grid.rebuild();

    let mut region_graph = HierarchicalRegionGraph::from_grid(&grid, 16)
        .unwrap_or_else(|err| panic!("failed to create region graph: {err}"));

    let unit_count = 240_usize;
    let mut bodies = Vec::with_capacity(unit_count);
    for i in 0..unit_count {
        let row = (i / 20) as f32;
        let col = (i % 20) as f32;
        bodies.push(CircleBody {
            id: (i + 1) as u64,
            position: Vec2::new(4.0 + col * 0.9, 10.0 + row * 0.9),
            radius: 0.35,
        });
    }

    let mut spatial_grid = SpatialHashGrid::new(2.0);
    let mut crowd_scratch = CrowdFlowScratch::with_capacity(unit_count);
    let mut velocities = Vec::with_capacity(unit_count);

    // Warm up both obstacle-present and obstacle-absent dirty-rebuild paths so internal
    // scratch capacities reach steady state.
    let gate_min = GridCoord::new(28, 20);
    let gate_max = GridCoord::new(30, 36);
    grid.apply_dynamic_obstacle_rect(gate_min, gate_max, true);
    let _ = region_graph.refresh_from_grid_dirty(&grid);
    let _ = grid.rebuild_dirty_region();
    compute_crowd_velocities_into(
        &grid,
        &mut spatial_grid,
        &bodies,
        4.0,
        2.0,
        &mut crowd_scratch,
        &mut velocities,
    );

    grid.apply_dynamic_obstacle_rect(gate_min, gate_max, false);
    let _ = region_graph.refresh_from_grid_dirty(&grid);
    let _ = grid.rebuild_dirty_region();
    compute_crowd_velocities_into(
        &grid,
        &mut spatial_grid,
        &bodies,
        4.0,
        2.0,
        &mut crowd_scratch,
        &mut velocities,
    );

    let mut sample_accum = Vec2::ZERO;
    let allocs = measure_thread_allocations(|| {
        for frame in 0..12_u32 {
            let blocked = frame.is_multiple_of(2);
            let _ = grid.apply_dynamic_obstacle_rect(gate_min, gate_max, blocked);
            let _ = region_graph.refresh_from_grid_dirty(&grid);
            let _ = grid.rebuild_dirty_region();

            compute_crowd_velocities_into(
                &grid,
                &mut spatial_grid,
                &bodies,
                4.0,
                2.0,
                &mut crowd_scratch,
                &mut velocities,
            );
            for body in &bodies {
                sample_accum += grid.sample_flow_vec2(body.position);
            }
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state flow-field dirty rebuild, region-graph refresh, and crowd sampling must perform 0 heap allocations"
    );
    assert!(sample_accum.is_finite());
    assert_eq!(velocities.len(), unit_count);
    assert!(velocities.iter().all(|v| v.is_finite()));
}

#[test]
fn zero_alloc_steady_state_avoidance_scheduler_formation_and_tile_queries() {
    let solver = DeterministicLocalAvoidanceSolver::default();
    let unit_count = 240_usize;
    let mut agents_sorted = Vec::with_capacity(unit_count);
    for i in 0..unit_count {
        let row = (i / 20) as f32;
        let col = (i % 20) as f32;
        let dir = if i.is_multiple_of(2) {
            1.0_f32
        } else {
            -1.0_f32
        };
        agents_sorted.push(AvoidanceAgent::new(
            (i + 1) as u64,
            Vec3::new(col * 0.9 - 9.0, 0.0, row * 0.9 - 5.0),
            Vec3::new(dir * 2.5, 0.0, 0.0),
            Vec3::new(dir * 3.2, 0.0, ((i % 5) as f32 - 2.0) * 0.25),
            0.38,
            4.0,
        ));
    }
    let mut agents_unsorted = agents_sorted.clone();
    agents_unsorted.reverse();

    let mut avoidance_scratch = AvoidanceScratch::new();
    let mut avoidance_out = Vec::with_capacity(unit_count);

    let mut scheduler_mixed = StaggeredScheduler::with_budget(4, 64)
        .unwrap_or_else(|err| panic!("failed to create scheduler: {err}"));
    let scheduler_uniform = StaggeredScheduler::with_budget(4, 64)
        .unwrap_or_else(|err| panic!("failed to create uniform scheduler: {err}"));
    let candidates_mixed: Vec<ScheduledEntity> = (0..unit_count as u64)
        .map(|slot| ScheduledEntity::new(slot, (slot % 5) as u32))
        .collect();
    let candidates_uniform: Vec<ScheduledEntity> = (0..unit_count as u64)
        .map(ScheduledEntity::with_default_priority)
        .collect();
    let mut sched_scratch = Vec::with_capacity(unit_count);
    let mut sched_out = Vec::with_capacity(unit_count);

    let grid = FlowFieldGrid::new(48, 48, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
    let mut planner = FormationPlanner::new();
    let form_cfg = FormationConfig {
        pattern: FormationPattern::Grid { columns: 8 },
        spacing: 1.4,
        unit_radius: 0.35,
        max_projection_radius_cells: 12,
        enforce_connectivity_to_anchor: false,
    };
    let form_unit_positions: Vec<Vec2> = (0..32)
        .map(|i| Vec2::new(10.0 + (i % 8) as f32 * 1.2, 10.0 + (i / 8) as f32 * 1.2))
        .collect();
    let mut offsets_buf = Vec::with_capacity(32);
    let mut slot_taken_buf = Vec::with_capacity(32);
    let mut assignments_buf = Vec::with_capacity(32);

    let tiled_cfg = TiledNavMeshConfig::default();
    let mut overlap_tiles: Vec<NavTileCoord> = Vec::with_capacity(64);
    let query_bounds = NavWorldBounds::from_xz(-8.0, 8.0, -8.0, 8.0);

    // Warm up every scratch buffer once.
    solver.solve_into(&agents_sorted, &mut avoidance_scratch, &mut avoidance_out);
    solver.solve_into(&agents_unsorted, &mut avoidance_scratch, &mut avoidance_out);
    scheduler_mixed.select_next_due_with_scratch(
        &candidates_mixed,
        &mut sched_scratch,
        &mut sched_out,
    );
    scheduler_uniform.select_due_into(0, &candidates_uniform, &mut sched_out);
    generate_formation_offsets_into(FormationPattern::Wedge, 32, 1.4, Vec2::Y, &mut offsets_buf);
    let slots = planner.allocate_slots(&grid, None, Vec2::new(24.0, 24.0), Vec2::Y, 32, form_cfg);
    assign_units_to_slots_deterministic_into(
        &form_unit_positions,
        slots,
        &mut slot_taken_buf,
        &mut assignments_buf,
    );
    tiled_cfg.tiles_overlapping_bounds_into(query_bounds, &mut overlap_tiles);

    let allocs = measure_thread_allocations(|| {
        for tick in 0..20_u64 {
            let input = if tick.is_multiple_of(2) {
                &agents_sorted
            } else {
                &agents_unsorted
            };
            solver.solve_into(input, &mut avoidance_scratch, &mut avoidance_out);

            scheduler_mixed.select_next_due_with_scratch(
                &candidates_mixed,
                &mut sched_scratch,
                &mut sched_out,
            );
            scheduler_uniform.select_due_into(tick, &candidates_uniform, &mut sched_out);

            generate_formation_offsets_into(
                FormationPattern::Circle,
                32,
                1.4,
                Vec2::X,
                &mut offsets_buf,
            );
            let slots =
                planner.allocate_slots(&grid, None, Vec2::new(24.0, 24.0), Vec2::Y, 32, form_cfg);
            assign_units_to_slots_deterministic_into(
                &form_unit_positions,
                slots,
                &mut slot_taken_buf,
                &mut assignments_buf,
            );

            tiled_cfg.tiles_overlapping_bounds_into(query_bounds, &mut overlap_tiles);
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state avoidance solver, scheduler, formation planner, and tile overlap queries must perform 0 heap allocations"
    );
    assert_eq!(avoidance_out.len(), unit_count);
    assert!(avoidance_out.iter().all(|(_, v)| v.is_finite()));
    assert_eq!(assignments_buf.len(), 32);
    assert!(!overlap_tiles.is_empty());
}

#[test]
fn zero_alloc_steady_state_nav_runtime_queries_and_path_slice_updates() {
    let mut geom = NavMeshInputGeometry::new();
    geom.add_horizontal_plate(0.0, 20.0, 0.0, 20.0, 0.0);
    let asset = bake_navmesh(&geom, &NavMeshBakeConfig::default())
        .unwrap_or_else(|err| panic!("failed to bake arena navmesh: {err}"));

    let mut runtime = NavRuntime::new(0.4);
    runtime
        .add_island(&asset, Vec3::ZERO, 0.0)
        .unwrap_or_else(|err| panic!("failed to add island: {err}"));

    let mut agent_handles = Vec::with_capacity(64);
    for i in 0..64_u32 {
        let x = 2.0 + (i % 8) as f32 * 2.0;
        let z = 2.0 + (i / 8) as f32 * 2.0;
        let handle = runtime.add_agent(Vec3::new(x, 0.0, z), NavAgentConfig::default());
        let _ = runtime.set_agent_target(handle, Some(Vec3::new(18.0 - (i % 8) as f32, 0.0, 18.0)));
        agent_handles.push(handle);
    }
    runtime.step(1.0 / 60.0);

    let waypoints = [
        Vec3::new(4.0, 0.0, 4.0),
        Vec3::new(10.0, 0.0, 10.0),
        Vec3::new(16.0, 0.0, 16.0),
    ];
    let mut avoidance_scratch = AvoidanceScratch::new();
    let mut avoidance_out = Vec::with_capacity(agent_handles.len());

    // Warm up per-agent waypoint vectors and avoidance scratch.
    for &handle in &agent_handles {
        runtime
            .set_agent_path_slice(handle, &waypoints)
            .unwrap_or_else(|err| panic!("failed to set agent path slice: {err}"));
    }
    runtime.compute_avoidance_velocities_into(
        LocalAvoidanceConfig::default(),
        &mut avoidance_scratch,
        &mut avoidance_out,
    );
    let _ = runtime.sample_point(Vec3::new(10.0, 0.0, 10.0));
    let _ =
        runtime.clamp_position_to_navmesh(Vec3::new(10.5, 0.0, 10.5), Vec3::new(10.0, 0.0, 10.0));

    let mut clamped_accum = Vec3::ZERO;
    let allocs = measure_thread_allocations(|| {
        for _ in 0..20 {
            for &handle in &agent_handles {
                let _ = runtime.set_agent_path_slice(handle, &waypoints);
            }
            runtime.compute_avoidance_velocities_into(
                LocalAvoidanceConfig::default(),
                &mut avoidance_scratch,
                &mut avoidance_out,
            );
            if let Ok(pt) = runtime.sample_point(Vec3::new(10.0, 0.0, 10.0)) {
                clamped_accum += pt;
            }
            clamped_accum += runtime
                .clamp_position_to_navmesh(Vec3::new(10.5, 0.0, 10.5), Vec3::new(10.0, 0.0, 10.0));
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state NavRuntime avoidance, path-slice update, sample_point, and clamp_position_to_navmesh must perform 0 heap allocations"
    );
    assert!(clamped_accum.is_finite());
    assert_eq!(avoidance_out.len(), agent_handles.len());
}

struct CrowdStressRunResult {
    checkpoint_hashes: Vec<[u8; 32]>,
    final_positions_hash: [u8; 32],
    final_velocities_hash: [u8; 32],
    final_flow_hash: [u8; 32],
    final_region_hash: [u8; 32],
    final_scheduler_hash: [u8; 32],
    initial_avg_goal_dist: f32,
    final_avg_goal_dist: f32,
    max_obstacle_violations: usize,
}

fn run_dense_crowd_240_stress(seed: u64, reverse_input_order: bool) -> CrowdStressRunResult {
    const GRID_SIZE: u32 = 64;
    const UNIT_COUNT: usize = 240;
    const TOTAL_TICKS: u64 = 120;
    const DT: f32 = 1.0 / 30.0;
    const MAX_SPEED: f32 = 4.2;
    const UNIT_RADIUS: f32 = 0.32;

    let mut rng = SplitMix64::new(seed);
    let mut grid = FlowFieldGrid::new(GRID_SIZE, GRID_SIZE, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to build 64x64 grid: {err}"));
    let goal_a = GridCoord::new(56, 32);
    let goal_b = GridCoord::new(56, 48);
    grid.set_goals(&[goal_a, goal_b]);
    grid.rebuild();

    let mut region_graph = HierarchicalRegionGraph::from_grid(&grid, 16)
        .unwrap_or_else(|err| panic!("failed to build region graph: {err}"));

    let mut scheduler = StaggeredScheduler::with_budget(4, 80)
        .unwrap_or_else(|err| panic!("failed to build scheduler: {err}"));
    let solver = DeterministicLocalAvoidanceSolver::default();
    let mut avoidance_scratch = AvoidanceScratch::new();
    let mut avoidance_out = Vec::with_capacity(UNIT_COUNT);
    let mut sched_scratch = Vec::with_capacity(UNIT_COUNT);
    let mut due_slots = Vec::with_capacity(UNIT_COUNT);

    let mut entity_ids = Vec::with_capacity(UNIT_COUNT);
    let mut positions = Vec::with_capacity(UNIT_COUNT);
    let mut velocities = Vec::with_capacity(UNIT_COUNT);
    let mut candidates = Vec::with_capacity(UNIT_COUNT);

    for i in 0..UNIT_COUNT {
        let row = (i / 15) as f32;
        let col = (i % 15) as f32;
        let jitter_x = (rng.next_unit_f32() - 0.5) * 0.2;
        let jitter_y = (rng.next_unit_f32() - 0.5) * 0.2;
        let pos = Vec2::new(
            (3.0 + col * 1.15 + jitter_x).clamp(1.5, 22.0),
            (12.0 + row * 2.2 + jitter_y).clamp(1.5, 62.0),
        );
        let id = 1000 + i as u64;
        entity_ids.push(id);
        positions.push(pos);
        velocities.push(Vec2::ZERO);
        candidates.push(ScheduledEntity::new(id, (i % 4) as u32));
    }

    let goal_center = Vec2::new(56.5, 40.0);
    let initial_avg_goal_dist = positions
        .iter()
        .map(|p| p.distance(goal_center))
        .sum::<f32>()
        / UNIT_COUNT as f32;

    // Pre-defined dynamic obstacles that churn every 6 ticks (chokepoints + temporary barriers),
    // always leaving walkable detours around them so units cannot be permanently walled off.
    let dynamic_rects: [(GridCoord, GridCoord); 4] = [
        (GridCoord::new(26, 16), GridCoord::new(27, 30)),
        (GridCoord::new(34, 34), GridCoord::new(35, 48)),
        (GridCoord::new(42, 18), GridCoord::new(43, 32)),
        (GridCoord::new(30, 44), GridCoord::new(31, 54)),
    ];
    let mut active_obstacles = [false; 4];

    let mut agents_input = Vec::with_capacity(UNIT_COUNT);
    let mut checkpoint_hashes = Vec::new();
    let mut max_obstacle_violations = 0_usize;

    for tick in 0..TOTAL_TICKS {
        if tick > 0 && tick.is_multiple_of(6) {
            let slot = ((tick / 6) as usize) % dynamic_rects.len();
            let next_blocked = !active_obstacles[slot];
            let (rmin, rmax) = dynamic_rects[slot];
            // Only place an obstacle if no unit currently occupies those cells, simulating
            // valid dynamic obstacle placement without spawning directly on top of a unit.
            let occupied = next_blocked
                && positions.iter().any(|&p| {
                    grid.world_to_grid(p).is_some_and(|c| {
                        c.x >= rmin.x && c.x <= rmax.x && c.y >= rmin.y && c.y <= rmax.y
                    })
                });
            if !occupied {
                active_obstacles[slot] = next_blocked;
                let _ = grid.apply_dynamic_obstacle_rect(rmin, rmax, next_blocked);
                let extra_cost = if next_blocked { 20 } else { 0 };
                let _ = grid.set_rect_traversal_cost(
                    GridCoord::new(rmin.x.saturating_sub(1), rmin.y.saturating_sub(1)),
                    GridCoord::new(
                        (rmax.x + 1).min(GRID_SIZE - 1),
                        (rmax.y + 1).min(GRID_SIZE - 1),
                    ),
                    extra_cost,
                );
                let _ = region_graph.refresh_from_grid_dirty(&grid);
                let _ = grid.rebuild_dirty_region();
            }
        }

        scheduler.select_next_due_with_scratch(&candidates, &mut sched_scratch, &mut due_slots);

        agents_input.clear();
        for i in 0..UNIT_COUNT {
            let pos = positions[i];
            let flow = grid.sample_flow_vec2(pos);
            let pref_2d = if flow.length_squared() > 1e-6 {
                flow * MAX_SPEED
            } else {
                (goal_center - pos).normalize_or_zero() * (MAX_SPEED * 0.5)
            };
            agents_input.push(AvoidanceAgent::new(
                entity_ids[i],
                Vec3::new(pos.x, 0.0, pos.y),
                Vec3::new(velocities[i].x, 0.0, velocities[i].y),
                Vec3::new(pref_2d.x, 0.0, pref_2d.y),
                UNIT_RADIUS,
                MAX_SPEED,
            ));
        }

        if reverse_input_order {
            agents_input.reverse();
        }
        solver.solve_into(&agents_input, &mut avoidance_scratch, &mut avoidance_out);
        assert_eq!(avoidance_out.len(), UNIT_COUNT);

        let mut tick_violations = 0_usize;
        for (i, &(_, resolved_vel)) in avoidance_out.iter().enumerate() {
            assert!(
                resolved_vel.is_finite(),
                "non-finite avoidance velocity at tick {tick} unit {i}: {resolved_vel:?}"
            );
            let vel_2d = Vec2::new(resolved_vel.x, resolved_vel.z);
            let candidate = positions[i] + vel_2d * DT;
            let clamped = Vec2::new(
                candidate.x.clamp(0.5, (GRID_SIZE as f32) - 0.5),
                candidate.y.clamp(0.5, (GRID_SIZE as f32) - 0.5),
            );
            let next_pos = if grid
                .world_to_grid(clamped)
                .is_some_and(|c| grid.is_walkable(c))
            {
                clamped
            } else {
                // Slide along walkable axis if direct step hits a dynamic obstacle wall.
                let slide_x = Vec2::new(clamped.x, positions[i].y);
                let slide_y = Vec2::new(positions[i].x, clamped.y);
                if grid
                    .world_to_grid(slide_x)
                    .is_some_and(|c| grid.is_walkable(c))
                {
                    slide_x
                } else if grid
                    .world_to_grid(slide_y)
                    .is_some_and(|c| grid.is_walkable(c))
                {
                    slide_y
                } else {
                    positions[i]
                }
            };

            assert!(
                next_pos.is_finite(),
                "non-finite position at tick {tick} unit {i}: {next_pos:?}"
            );
            if !grid
                .world_to_grid(next_pos)
                .is_some_and(|c| grid.is_walkable(c))
            {
                tick_violations += 1;
            }
            velocities[i] = (next_pos - positions[i]) / DT;
            positions[i] = next_pos;
        }
        if tick_violations > max_obstacle_violations {
            max_obstacle_violations = tick_violations;
        }

        if tick == 30 || tick == 60 || tick == 90 || tick == TOTAL_TICKS - 1 {
            let mut hasher = blake3::Hasher::new();
            hasher.update(&tick.to_le_bytes());
            hasher.update(&grid.deterministic_hash());
            hasher.update(&region_graph.deterministic_hash());
            hasher.update(&scheduler.state_hash());
            for i in 0..UNIT_COUNT {
                hasher.update(&entity_ids[i].to_le_bytes());
                hasher.update(&canonical_f32_bits(positions[i].x).to_le_bytes());
                hasher.update(&canonical_f32_bits(positions[i].y).to_le_bytes());
                hasher.update(&canonical_f32_bits(velocities[i].x).to_le_bytes());
                hasher.update(&canonical_f32_bits(velocities[i].y).to_le_bytes());
            }
            checkpoint_hashes.push(*hasher.finalize().as_bytes());
        }
    }

    let mut pos_hasher = blake3::Hasher::new();
    let mut vel_hasher = blake3::Hasher::new();
    for i in 0..UNIT_COUNT {
        pos_hasher.update(&canonical_f32_bits(positions[i].x).to_le_bytes());
        pos_hasher.update(&canonical_f32_bits(positions[i].y).to_le_bytes());
        vel_hasher.update(&canonical_f32_bits(velocities[i].x).to_le_bytes());
        vel_hasher.update(&canonical_f32_bits(velocities[i].y).to_le_bytes());
    }

    let final_avg_goal_dist = positions
        .iter()
        .map(|p| p.distance(goal_center))
        .sum::<f32>()
        / UNIT_COUNT as f32;

    CrowdStressRunResult {
        checkpoint_hashes,
        final_positions_hash: *pos_hasher.finalize().as_bytes(),
        final_velocities_hash: *vel_hasher.finalize().as_bytes(),
        final_flow_hash: grid.deterministic_hash(),
        final_region_hash: region_graph.deterministic_hash(),
        final_scheduler_hash: scheduler.state_hash(),
        initial_avg_goal_dist,
        final_avg_goal_dist,
        max_obstacle_violations,
    }
}

#[test]
fn crowd_240_units_dense_avoidance_and_dynamic_obstacles_bit_exact_determinism() {
    const SEED: u64 = 0x2280_0240_C0DE_5EED;

    let run_a = run_dense_crowd_240_stress(SEED, false);
    let run_b = run_dense_crowd_240_stress(SEED, false);
    let run_reversed_input = run_dense_crowd_240_stress(SEED, true);

    assert_eq!(run_a.checkpoint_hashes, run_b.checkpoint_hashes);
    assert_eq!(run_a.final_positions_hash, run_b.final_positions_hash);
    assert_eq!(run_a.final_velocities_hash, run_b.final_velocities_hash);
    assert_eq!(run_a.final_flow_hash, run_b.final_flow_hash);
    assert_eq!(run_a.final_region_hash, run_b.final_region_hash);
    assert_eq!(run_a.final_scheduler_hash, run_b.final_scheduler_hash);

    // Shuffled/reversed input agent order must still yield bit-exact identical trajectories.
    assert_eq!(
        run_a.checkpoint_hashes, run_reversed_input.checkpoint_hashes,
        "dense crowd avoidance must be bit-exact invariant to input slice order"
    );
    assert_eq!(
        run_a.final_positions_hash,
        run_reversed_input.final_positions_hash
    );
    assert_eq!(
        run_a.final_velocities_hash,
        run_reversed_input.final_velocities_hash
    );

    assert_eq!(
        run_a.max_obstacle_violations, 0,
        "no unit may tunnel into an impassable dynamic obstacle cell"
    );
    assert!(
        run_a.final_avg_goal_dist + 3.0 < run_a.initial_avg_goal_dist,
        "240-unit crowd must make clear forward progress without global deadlock (initial={}, final={})",
        run_a.initial_avg_goal_dist,
        run_a.final_avg_goal_dist
    );
}

fn run_tiled_navmesh_200_agent_dynamic_obstacle_churn() -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut geom = NavMeshInputGeometry::new();
    geom.add_horizontal_plate(0.0, 24.0, 0.0, 24.0, 0.0);

    let tiled_cfg = TiledNavMeshConfig {
        bake: NavMeshBakeConfig {
            agent_radius: 0.4,
            agent_height: 1.8,
            walkable_climb: 0.4,
            cell_size_fraction: 1.5,
            cell_height_fraction: 2.0,
            min_region_size: 2,
            merge_region_size: 8,
            ..NavMeshBakeConfig::default()
        },
        tile_size_cells: 16,
        origin_xz: [0.0, 0.0],
    };

    let mut tiled = TiledNavMesh::bake_all(&geom, tiled_cfg)
        .unwrap_or_else(|err| panic!("failed to bake tiled navmesh: {err}"));
    let mut runtime = NavRuntime::new(0.4);
    let mut tile_islands: BTreeMap<NavTileCoord, u64> = BTreeMap::new();
    tiled
        .sync_to_runtime(&mut runtime, &mut tile_islands)
        .unwrap_or_else(|err| panic!("failed to sync tiled navmesh: {err}"));

    const AGENT_COUNT: usize = 200;
    let mut handles = Vec::with_capacity(AGENT_COUNT);
    for i in 0..AGENT_COUNT {
        let row = (i / 20) as f32;
        let col = (i % 20) as f32;
        let start = Vec3::new(2.0 + col * 1.0, 0.0, 2.0 + row * 0.8);
        let goal = Vec3::new(22.0 - col * 1.0, 0.0, 22.0 - row * 0.8);
        let handle = runtime.add_agent(start, NavAgentConfig::default());
        runtime
            .set_agent_target(handle, Some(goal))
            .unwrap_or_else(|err| panic!("failed to set agent target: {err}"));
        handles.push(handle);
    }

    let avoidance_cfg = LocalAvoidanceConfig::default();
    let mut out_vels = Vec::with_capacity(AGENT_COUNT);
    let mut active_obstacle_id: Option<u64> = None;
    let mut path_hasher = blake3::Hasher::new();

    for step_idx in 0..18_u32 {
        match step_idx {
            3 => {
                let id = tiled
                    .register_dynamic_obstacle(NavWorldBounds::new(
                        Vec3::new(10.0, -0.5, 10.0),
                        Vec3::new(14.0, 2.5, 14.0),
                    ))
                    .unwrap_or_else(|err| panic!("failed to register dynamic obstacle: {err}"));
                active_obstacle_id = Some(id);
                let _ = tiled
                    .rebuild_dirty_tiles_and_sync(&geom, &mut runtime, &mut tile_islands)
                    .unwrap_or_else(|err| panic!("failed to rebuild dirty tiles: {err}"));
            }
            8 => {
                if let Some(id) = active_obstacle_id {
                    let _ = tiled
                        .update_dynamic_obstacle(
                            id,
                            NavWorldBounds::new(
                                Vec3::new(11.0, -0.5, 9.0),
                                Vec3::new(15.0, 2.5, 13.0),
                            ),
                        )
                        .unwrap_or_else(|err| panic!("failed to update dynamic obstacle: {err}"));
                    let _ = tiled
                        .rebuild_dirty_tiles_and_sync(&geom, &mut runtime, &mut tile_islands)
                        .unwrap_or_else(|err| panic!("failed to rebuild dirty tiles: {err}"));
                }
            }
            13 => {
                if let Some(id) = active_obstacle_id.take() {
                    assert!(tiled.remove_dynamic_obstacle(id));
                    let _ = tiled
                        .rebuild_dirty_tiles_and_sync(&geom, &mut runtime, &mut tile_islands)
                        .unwrap_or_else(|err| panic!("failed to rebuild dirty tiles: {err}"));
                }
            }
            _ => {}
        }

        runtime.step_with_avoidance_into(1.0 / 30.0, avoidance_cfg, &mut out_vels);
        assert_eq!(out_vels.len(), AGENT_COUNT);
        for &(_, vel) in &out_vels {
            assert!(vel.is_finite(), "non-finite velocity in tiled crowd step");
        }
        for &handle in &handles {
            let pos = runtime
                .integrate_agent_motion(handle, 1.0 / 30.0)
                .unwrap_or_else(|err| panic!("failed to integrate agent {handle}: {err}"));
            assert!(pos.is_finite(), "non-finite integrated position");
        }

        if step_idx == 4 || step_idx == 9 || step_idx == 14 {
            let mut path_buf = Vec::new();
            runtime
                .find_path_into(
                    Vec3::new(2.0, 0.0, 12.0),
                    Vec3::new(22.0, 0.0, 12.0),
                    &mut path_buf,
                )
                .unwrap_or_else(|err| panic!("path query failed at step {step_idx}: {err}"));
            assert!(!path_buf.is_empty());
            path_hasher.update(&step_idx.to_le_bytes());
            path_hasher.update(&(path_buf.len() as u64).to_le_bytes());
            for step in &path_buf {
                match *step {
                    unbound_engine_nav::NavPathStep::Waypoint(p) => {
                        assert!(p.is_finite());
                        path_hasher.update(&[0]);
                        path_hasher.update(&canonical_f32_bits(p.x).to_le_bytes());
                        path_hasher.update(&canonical_f32_bits(p.y).to_le_bytes());
                        path_hasher.update(&canonical_f32_bits(p.z).to_le_bytes());
                    }
                    unbound_engine_nav::NavPathStep::AnimationLink {
                        start_point,
                        end_point,
                        link_handle,
                    } => {
                        assert!(start_point.is_finite() && end_point.is_finite());
                        path_hasher.update(&[1]);
                        path_hasher.update(&link_handle.unwrap_or(0).to_le_bytes());
                        path_hasher.update(&canonical_f32_bits(start_point.x).to_le_bytes());
                        path_hasher.update(&canonical_f32_bits(end_point.z).to_le_bytes());
                    }
                }
            }
        }
    }

    (
        tiled.deterministic_hash(),
        runtime.deterministic_hash(),
        *path_hasher.finalize().as_bytes(),
    )
}

#[test]
fn tiled_navmesh_200_units_dynamic_obstacle_churn_bit_exact_determinism() {
    let run_a = run_tiled_navmesh_200_agent_dynamic_obstacle_churn();
    let run_b = run_tiled_navmesh_200_agent_dynamic_obstacle_churn();

    assert_eq!(
        run_a.0, run_b.0,
        "TiledNavMesh hash must be bit-exact across independent runs"
    );
    assert_eq!(
        run_a.1, run_b.1,
        "NavRuntime 200-agent crowd state hash must be bit-exact across independent runs"
    );
    assert_eq!(
        run_a.2, run_b.2,
        "NavMesh pathfinding hashes during dynamic obstacle churn must be bit-exact"
    );
}
