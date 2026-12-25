//! `unbound-engine-nav` 纯 CPU 无头集成测试套件。
//!
//! 覆盖：
//! - 全整数 Flow Field（障碍绕行、多目标汇聚、不可达标记、目标落墙兜底、千级大群协同、双跑确定性）
//! - `rerecast 1.0.0`（`libm`）离线烘焙 3D 庭院白盒 `.navmesh` 资产与二进制持久化
//! - `landmass 0.9.3` 路径规划、`dodgy_2d` ORCA 避障与 `AnimationLink` 跨层及打断恢复
//! - 分帧降频原语在 100+ 实体下的负载均衡与确定性平票排序

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_core::spatial::{CircleBody, SpatialHashGrid};
use unbound_engine_nav::{
    AgentState, AnimationLinkPhase, CrowdFlowScratch, DEADLOCK_STALL_TICKS,
    DEFAULT_REBUILD_INTERVAL_TICKS, FlowDir, FlowFieldGrid, GridCoord, NavAgentConfig,
    NavMeshAsset, NavMeshBakeConfig, NavMeshInputGeometry, NavPathStep, NavRuntime,
    ScheduledEntity, StaggeredScheduler, UNREACHABLE_COST, bake_navmesh, compute_crowd_velocities,
    compute_crowd_velocities_into, is_due_on_tick, sample_link_arc,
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

/// 构造包含左右双房间与精确 `2.2 * agent_radius` 窄门走廊的合法 `NavMeshAsset`。
fn build_narrow_doorway_navmesh_asset(agent_radius: f32) -> NavMeshAsset {
    let half_door = 1.1 * agent_radius;
    let xs = [0.0_f32, 7.0, 9.0, 16.0];
    let zs = [4.0_f32, 8.0 - half_door, 8.0 + half_door, 12.0];

    let mut vertices = Vec::with_capacity(16);
    for &z in &zs {
        for &x in &xs {
            vertices.push(Vec3::new(x, 0.0, z));
        }
    }

    let vid = |col: u32, row: u32| -> u32 { row * 4 + col };
    let quad = |col: u32, row: u32| -> Vec<u32> {
        // 在 `landmass` XY（即 `(x, -z)`）平面保持严格 CCW 绕序。
        vec![
            vid(col, row + 1),
            vid(col + 1, row + 1),
            vid(col + 1, row),
            vid(col, row),
        ]
    };

    let polygons = vec![
        // 左房间（3 块拼接）
        quad(0, 0),
        quad(0, 1),
        quad(0, 2),
        // 窄门走廊（宽度严格等于 `2.2 * agent_radius`）
        quad(1, 1),
        // 右房间（3 块拼接）
        quad(2, 0),
        quad(2, 1),
        quad(2, 2),
    ];

    NavMeshAsset {
        agent_radius,
        agent_height: 1.8,
        vertices,
        polygon_type_indices: vec![0; polygons.len()],
        polygons,
        height_mesh: None,
    }
}

/// 构造简单 3D 庭院白盒几何：主庭院地面、中央立柱障碍与独立二层高台。
fn build_courtyard_whitebox_geometry() -> NavMeshInputGeometry {
    let mut geom = NavMeshInputGeometry::new();
    // 主庭院地面：X in [0, 16], Z in [0, 16], Y = 0.0。
    geom.add_horizontal_plate(0.0, 16.0, 0.0, 16.0, 0.0);
    // 中央障碍立柱：X in [7, 9], Z in [6, 10], Y in [0, 3]。
    geom.add_box(Vec3::new(7.0, 0.0, 6.0), Vec3::new(9.0, 3.0, 10.0));
    // 独立二层高台（与地面分离，用于验证 AnimationLink 跨层穿越）：X in [18, 26], Z in [4, 12], Y = 2.5。
    geom.add_horizontal_plate(18.0, 26.0, 4.0, 12.0, 2.5);
    geom
}

/// 生成用于 3D 庭院的烘焙参数。
fn courtyard_bake_config() -> NavMeshBakeConfig {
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
fn flow_field_multi_goal_obstacles_unreachable_and_determinism() {
    let build_grid = || -> FlowFieldGrid {
        let mut grid = FlowFieldGrid::new(20, 20, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
        // 竖向隔墙留出口，检验障碍绕行。
        grid.fill_rect_blocked(GridCoord::new(10, 0), GridCoord::new(10, 15), true);
        // 封闭房间 (1..=3, 1..=3) 仅留内部 (2, 2) 为可行走但与外部完全隔绝。
        grid.fill_rect_blocked(GridCoord::new(1, 1), GridCoord::new(3, 3), true);
        grid.set_blocked(GridCoord::new(2, 2), false);

        // 两个目标分别位于左下方与右上方，验证多目标汇聚。
        grid.set_goals(&[GridCoord::new(2, 18), GridCoord::new(18, 2)]);
        grid.rebuild();
        grid
    };

    let grid_a = build_grid();
    let grid_b = build_grid();

    // 跨次运行 100% 确定性。
    assert_eq!(grid_a.deterministic_hash(), grid_b.deterministic_hash());

    // 封闭房间内单元必须标记为不可达且流向为零。
    assert!(!grid_a.is_reachable(GridCoord::new(2, 2)));
    assert_eq!(
        grid_a.integration_cost(GridCoord::new(2, 2)),
        Some(UNREACHABLE_COST)
    );
    assert_eq!(grid_a.flow_dir(GridCoord::new(2, 2)), Some(FlowDir::ZERO));

    // 靠近左目标的点应收敛到左目标 (2, 18)。
    let mut p_left = GridCoord::new(5, 16);
    for _ in 0..40 {
        if p_left == GridCoord::new(2, 18) {
            break;
        }
        let dir = grid_a.flow_dir(p_left).unwrap_or(FlowDir::ZERO);
        assert!(!dir.is_zero());
        p_left = GridCoord::new(
            (i64::from(p_left.x) + i64::from(dir.dx)) as u32,
            (i64::from(p_left.y) + i64::from(dir.dy)) as u32,
        );
        assert!(grid_a.is_walkable(p_left));
    }
    assert_eq!(p_left, GridCoord::new(2, 18));

    // 靠近右目标的点应收敛到右目标 (18, 2)。
    let mut p_right = GridCoord::new(14, 6);
    for _ in 0..40 {
        if p_right == GridCoord::new(18, 2) {
            break;
        }
        let dir = grid_a.flow_dir(p_right).unwrap_or(FlowDir::ZERO);
        assert!(!dir.is_zero());
        p_right = GridCoord::new(
            (i64::from(p_right.x) + i64::from(dir.dx)) as u32,
            (i64::from(p_right.y) + i64::from(dir.dy)) as u32,
        );
        assert!(grid_a.is_walkable(p_right));
    }
    assert_eq!(p_right, GridCoord::new(18, 2));
}

#[test]
fn flow_field_goal_inside_wall_falls_back_cleanly_and_drives_thousand_crowd() {
    let mut grid = FlowFieldGrid::new(64, 64, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
    // 将目标置于闭合障碍块中心，验证 BFS 代理格回退不崩溃且周围可达。
    grid.fill_rect_blocked(GridCoord::new(30, 30), GridCoord::new(34, 34), true);
    grid.set_goals(&[GridCoord::new(32, 32)]);
    grid.rebuild();
    assert!(grid.is_reachable(GridCoord::new(28, 32)));

    // 构造 1,024 个大群实体，验证 Flow Field + core::spatial 分离力确定性协同。
    let mut bodies = Vec::with_capacity(1024);
    for i in 0_u32..1024 {
        let row = i / 32;
        let col = i % 32;
        bodies.push(CircleBody {
            id: u64::from(i + 1),
            position: Vec2::new(4.0 + col as f32 * 0.75, 4.0 + row as f32 * 0.75),
            radius: 0.45,
        });
    }

    let mut spatial_a = SpatialHashGrid::new(2.0);
    let mut spatial_b = SpatialHashGrid::new(2.0);
    let vel_a = compute_crowd_velocities(&grid, &mut spatial_a, &bodies, 4.0, 2.0);
    let vel_b = compute_crowd_velocities(&grid, &mut spatial_b, &bodies, 4.0, 2.0);

    assert_eq!(vel_a.len(), 1024);
    assert_eq!(vel_a, vel_b);
    assert!(vel_a.iter().any(|v| v.length_squared() > 0.1));
}

#[test]
fn rerecast_bakes_courtyard_navmesh_deterministically_with_file_roundtrip() {
    let geom = build_courtyard_whitebox_geometry();
    let cfg = courtyard_bake_config();

    let asset_a =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("first navmesh bake failed: {err}"));
    let asset_b =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("second navmesh bake failed: {err}"));

    assert!(asset_a.polygon_count() > 0);
    assert_eq!(asset_a.deterministic_hash(), asset_b.deterministic_hash());

    // 验证 .navmesh 文件持久化与反序列化字节一致。
    let temp_dir = tempfile::tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let file_path = temp_dir.path().join("courtyard.navmesh");
    asset_a
        .save_to_file(&file_path)
        .unwrap_or_else(|err| panic!("save .navmesh failed: {err}"));
    let loaded = NavMeshAsset::load_from_file(&file_path)
        .unwrap_or_else(|err| panic!("load .navmesh failed: {err}"));
    assert_eq!(asset_a.deterministic_hash(), loaded.deterministic_hash());
    assert!(loaded.to_landmass_mesh().is_ok());
}

#[test]
fn landmass_pathfinding_orca_avoidance_and_animation_link_traversal() {
    let geom = build_courtyard_whitebox_geometry();
    let cfg = courtyard_bake_config();
    let asset =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("navmesh bake failed: {err}"));

    // 1. 路径规划与 ORCA 双代理对向避障测试。
    let mut runtime = NavRuntime::new(cfg.agent_radius);
    let _island = runtime
        .add_island(&asset, Vec3::ZERO, 0.0)
        .unwrap_or_else(|err| panic!("add island failed: {err}"));

    // 首次步进以刷新导航数据，确保 sample_point / find_path 可用。
    runtime.step(1.0 / 60.0);

    // 验证绕过中央障碍柱的寻路。
    let path = runtime
        .find_path(Vec3::new(3.0, 0.0, 8.0), Vec3::new(13.0, 0.0, 8.0))
        .unwrap_or_else(|err| panic!("find_path around pillar failed: {err}"));
    assert!(!path.is_empty());

    let agent_cfg = NavAgentConfig {
        radius: 0.4,
        desired_speed: 3.0,
        max_speed: 4.5,
        target_reached_distance: Some(0.5),
    };
    // 两个代理在开阔庭院南侧对向行走，触发 dodgy_2d ORCA 局部避障。
    let a1 = runtime.add_agent(Vec3::new(2.0, 0.0, 3.0), agent_cfg);
    let a2 = runtime.add_agent(Vec3::new(14.0, 0.0, 3.0), agent_cfg);
    runtime
        .set_agent_target(a1, Some(Vec3::new(14.0, 0.0, 3.0)))
        .unwrap_or_else(|err| panic!("set target a1 failed: {err}"));
    runtime
        .set_agent_target(a2, Some(Vec3::new(2.0, 0.0, 3.0)))
        .unwrap_or_else(|err| panic!("set target a2 failed: {err}"));

    let dt = 1.0 / 60.0;
    let mut min_separation = f32::MAX;
    let mut saw_lateral_avoidance = false;

    for _ in 0..420 {
        runtime.step(dt);
        let p1 = runtime.agent_position(a1).unwrap_or(Vec3::ZERO);
        let p2 = runtime.agent_position(a2).unwrap_or(Vec3::ZERO);
        let v1 = runtime.desired_velocity(a1).unwrap_or(Vec3::ZERO);
        let v2 = runtime.desired_velocity(a2).unwrap_or(Vec3::ZERO);

        if v1.z.abs() > 0.05 || v2.z.abs() > 0.05 {
            saw_lateral_avoidance = true;
        }

        let next_p1 = p1 + v1 * dt;
        let next_p2 = p2 + v2 * dt;
        min_separation = min_separation.min(next_p1.distance(next_p2));

        let _ = runtime.sync_agent_state(a1, next_p1, v1);
        let _ = runtime.sync_agent_state(a2, next_p2, v2);

        if runtime.agent_state(a1) == Some(AgentState::ReachedTarget)
            && runtime.agent_state(a2) == Some(AgentState::ReachedTarget)
        {
            break;
        }
    }

    assert!(
        saw_lateral_avoidance,
        "expected ORCA lateral velocity deflection for head-on agents"
    );
    assert!(
        min_separation > 0.55,
        "head-on agents overlapped too closely: min_separation={min_separation}"
    );
    assert_eq!(runtime.agent_state(a1), Some(AgentState::ReachedTarget));
    assert_eq!(runtime.agent_state(a2), Some(AgentState::ReachedTarget));

    // 2. AnimationLink 跨层穿越（低台 -> 二层高台）与中途打断恢复测试。
    let mut link_runtime = NavRuntime::new(cfg.agent_radius);
    let _island2 = link_runtime
        .add_island(&asset, Vec3::ZERO, 0.0)
        .unwrap_or_else(|err| panic!("add island2 failed: {err}"));

    // 连接主庭院东侧 (X=14.8) 与二层高台西侧 (X=19.2, Y=2.5)。
    let link_handle = link_runtime.add_animation_link(
        (Vec3::new(14.8, 0.0, 6.0), Vec3::new(14.8, 0.0, 10.0)),
        (Vec3::new(19.2, 2.5, 6.0), Vec3::new(19.2, 2.5, 10.0)),
        1,
        1.0,
        true,
    );
    link_runtime.step(dt);

    // 校验 find_path 规划出包含 AnimationLink 的跨层路径。
    let cross_path = link_runtime
        .find_path(Vec3::new(12.0, 0.0, 8.0), Vec3::new(22.0, 2.5, 8.0))
        .unwrap_or_else(|err| panic!("cross-level find_path failed: {err}"));
    assert!(cross_path.iter().any(|step| matches!(
        step,
        NavPathStep::AnimationLink {
            link_handle: Some(h),
            ..
        } if *h == link_handle
    )));

    // 驱动代理完整穿越 AnimationLink 到达高台目标。
    let climber = link_runtime.add_agent(Vec3::new(12.5, 0.0, 8.0), agent_cfg);
    link_runtime
        .set_agent_target(climber, Some(Vec3::new(22.0, 2.5, 8.0)))
        .unwrap_or_else(|err| panic!("set climber target failed: {err}"));

    let mut traversed_link = false;
    for _ in 0..360 {
        link_runtime.step(dt);
        match link_runtime.agent_link_phase(climber) {
            Some(AnimationLinkPhase::Approaching { .. }) => {
                link_runtime
                    .begin_animation_link_traversal(climber)
                    .unwrap_or_else(|err| panic!("begin link traversal failed: {err}"));
            }
            Some(AnimationLinkPhase::Traversing { .. }) => {
                let _ = link_runtime
                    .advance_animation_link_traversal(climber, 0.25)
                    .unwrap_or_else(|err| panic!("advance link traversal failed: {err}"));
                if matches!(
                    link_runtime.agent_link_phase(climber),
                    Some(AnimationLinkPhase::Recovering { .. })
                ) {
                    traversed_link = true;
                }
            }
            _ => {
                let pos = link_runtime.agent_position(climber).unwrap_or(Vec3::ZERO);
                let vel = link_runtime.desired_velocity(climber).unwrap_or(Vec3::ZERO);
                let _ = link_runtime.sync_agent_state(climber, pos + vel * dt, vel);
            }
        }
        if link_runtime.agent_state(climber) == Some(AgentState::ReachedTarget) {
            break;
        }
    }

    assert!(
        traversed_link,
        "climber should have traversed AnimationLink"
    );
    assert_eq!(
        link_runtime.agent_state(climber),
        Some(AgentState::ReachedTarget)
    );
    let final_pos = link_runtime.agent_position(climber).unwrap_or(Vec3::ZERO);
    assert!(final_pos.y > 2.0, "climber should be on upper platform");

    // 3. 验证 50% 进度中途打断恢复后落点仍位于合法 NavMesh 上。
    let aborted_agent = link_runtime.add_agent(Vec3::new(12.5, 0.0, 8.0), agent_cfg);
    link_runtime
        .set_agent_target(aborted_agent, Some(Vec3::new(22.0, 2.5, 8.0)))
        .unwrap_or_else(|err| panic!("set aborted agent target failed: {err}"));

    let mut aborted_ok = false;
    for _ in 0..240 {
        link_runtime.step(dt);
        if matches!(
            link_runtime.agent_link_phase(aborted_agent),
            Some(AnimationLinkPhase::Approaching { .. })
        ) {
            link_runtime
                .begin_animation_link_traversal(aborted_agent)
                .unwrap_or_else(|err| panic!("begin abort link failed: {err}"));
            let _ = link_runtime
                .advance_animation_link_traversal(aborted_agent, 0.5)
                .unwrap_or_else(|err| panic!("advance to 50% failed: {err}"));
            let recovered = link_runtime
                .abort_animation_link_traversal(aborted_agent)
                .unwrap_or_else(|err| panic!("abort link failed: {err}"));
            assert!(
                link_runtime.sample_point(recovered).is_ok(),
                "recovered point must be valid on navmesh"
            );
            aborted_ok = true;
            break;
        }
        let pos = link_runtime
            .agent_position(aborted_agent)
            .unwrap_or(Vec3::ZERO);
        let vel = link_runtime
            .desired_velocity(aborted_agent)
            .unwrap_or(Vec3::ZERO);
        let _ = link_runtime.sync_agent_state(aborted_agent, pos + vel * dt, vel);
    }
    assert!(
        aborted_ok,
        "aborted agent should enter and safely abort AnimationLink"
    );
}

#[test]
fn staggered_scheduler_balances_load_and_orders_deterministically_for_hundred_plus_entities() {
    let stride = 8_u64;
    let entity_count = 160_u64;
    let scheduler = StaggeredScheduler::new(stride)
        .unwrap_or_else(|err| panic!("failed to create scheduler: {err}"));

    // 故意以乱序构造 160 个实体（含相同与不同优先级）。
    let mut candidates = Vec::with_capacity(entity_count as usize);
    for i in (0..entity_count).rev() {
        let priority = (i % 5) as u32;
        candidates.push(ScheduledEntity::new(i, priority));
    }

    let slots: Vec<u64> = candidates.iter().map(|c| c.entity_slot).collect();
    let distribution = scheduler.bucket_distribution(&slots);
    assert_eq!(distribution.len(), stride as usize);
    // 160 / 8 = 每帧恰好 20 个实体，完全均衡。
    for count in &distribution {
        assert_eq!(*count, 20);
    }

    let mut triggered_counts = vec![0_u32; entity_count as usize];
    for tick in 0..stride {
        let due_a = scheduler.select_due_entities(tick, &candidates);
        let due_b = scheduler.select_due_entities(tick, &candidates);
        assert_eq!(due_a, due_b);
        assert_eq!(due_a.len(), 20);

        // 验证同帧内严格满足优先级降序、平票按 entity_slot 升序。
        for pair in due_a.windows(2) {
            let left_slot = pair[0];
            let right_slot = pair[1];
            assert!(is_due_on_tick(tick, left_slot, stride));
            let left_prio = (left_slot % 5) as u32;
            let right_prio = (right_slot % 5) as u32;
            assert!(
                left_prio > right_prio || (left_prio == right_prio && left_slot < right_slot),
                "non-deterministic ordering at tick {tick}: ({left_slot}, {left_prio}) vs ({right_slot}, {right_prio})"
            );
        }

        for slot in due_a {
            triggered_counts[slot as usize] += 1;
        }
    }

    // 一个完整 stride 周期内，每个实体恰好被调度 1 次。
    assert!(triggered_counts.iter().all(|&count| count == 1));
}

#[test]
fn ac_nav_01_dual_run_determinism_flow_field_and_navmesh_trajectories() {
    let geom = build_courtyard_whitebox_geometry();
    let cfg = courtyard_bake_config();
    let asset =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("navmesh bake failed: {err}"));

    let run_once = || -> ([u8; 32], [u8; 32]) {
        let mut grid = FlowFieldGrid::new(32, 32, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
        grid.fill_rect_blocked(GridCoord::new(14, 4), GridCoord::new(16, 26), true);
        grid.set_min_rebuild_interval_ticks(DEFAULT_REBUILD_INTERVAL_TICKS);

        let mut runtime = NavRuntime::new(cfg.agent_radius);
        let _island = runtime
            .add_island(&asset, Vec3::ZERO, 0.0)
            .unwrap_or_else(|err| panic!("add island failed: {err}"));
        runtime.step(1.0 / 60.0);

        let agent_cfg = NavAgentConfig {
            radius: 0.4,
            desired_speed: 3.2,
            max_speed: 4.5,
            target_reached_distance: Some(0.5),
        };
        let a1 = runtime.add_agent(Vec3::new(2.0, 0.0, 4.0), agent_cfg);
        let a2 = runtime.add_agent(Vec3::new(14.0, 0.0, 12.0), agent_cfg);
        runtime
            .set_agent_target(a1, Some(Vec3::new(14.0, 0.0, 12.0)))
            .unwrap_or_else(|err| panic!("set target a1 failed: {err}"));
        runtime
            .set_agent_target(a2, Some(Vec3::new(2.0, 0.0, 4.0)))
            .unwrap_or_else(|err| panic!("set target a2 failed: {err}"));

        let dt = 1.0 / 60.0;
        for tick in 0_u64..200 {
            let goal_x = 4 + ((tick / 20) % 24) as u32;
            let goal_y = 26 - ((tick / 25) % 20) as u32;
            grid.set_goals(&[GridCoord::new(goal_x, goal_y)]);
            let _ = grid.rebuild_if_needed(tick);

            runtime.step(dt);
            let _ = runtime.integrate_agent_motion(a1, dt);
            let _ = runtime.integrate_agent_motion(a2, dt);
        }

        (grid.deterministic_hash(), runtime.deterministic_hash())
    };

    let (flow_a, nav_a) = run_once();
    let (flow_b, nav_b) = run_once();
    assert_eq!(
        flow_a, flow_b,
        "flow field hash must be byte-exact across runs"
    );
    assert_eq!(
        nav_a, nav_b,
        "navmesh trajectory hash must be byte-exact across runs"
    );
}

#[test]
fn ac_nav_02_flow_field_refresh_budget_and_zero_alloc_crowd_separation() {
    let mut grid = FlowFieldGrid::new(128, 128, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create 128x128 grid: {err}"));
    grid.fill_rect_blocked(GridCoord::new(60, 10), GridCoord::new(64, 110), true);
    grid.set_min_rebuild_interval_ticks(DEFAULT_REBUILD_INTERVAL_TICKS);

    // 预热角落目标，使内部堆与队列达到稳态容量。
    grid.set_goals(&[GridCoord::new(1, 1)]);
    assert!(grid.rebuild_if_needed(0));
    assert_eq!(grid.rebuild_count(), 1);

    // 预算冷却期内（tick 1..7）变更目标仅标脏而不触发重建。
    grid.set_goals(&[GridCoord::new(126, 126)]);
    for tick in 1..DEFAULT_REBUILD_INTERVAL_TICKS {
        assert!(
            !grid.rebuild_if_needed(tick),
            "should throttle rebuild within budget interval at tick {tick}"
        );
    }
    assert_eq!(grid.rebuild_count(), 1);

    // 到达预算边界时允许重建。
    assert!(grid.rebuild_if_needed(DEFAULT_REBUILD_INTERVAL_TICKS));
    assert_eq!(grid.rebuild_count(), 2);

    // 构造 1,024 个大群实体并预热空间网格与零分配 scratch 缓冲。
    let mut bodies = Vec::with_capacity(1024);
    for i in 0_u32..1024 {
        let row = i / 32;
        let col = i % 32;
        bodies.push(CircleBody {
            id: u64::from(i + 1),
            position: Vec2::new(8.0 + col as f32 * 0.75, 8.0 + row as f32 * 0.75),
            radius: 0.45,
        });
    }

    let mut spatial_grid = SpatialHashGrid::new(2.0);
    let mut scratch = CrowdFlowScratch::with_capacity(bodies.len());
    let mut velocities = Vec::with_capacity(bodies.len());

    // 两次预热确保空间网格桶与分离缓冲达到稳态容量。
    for _ in 0..2 {
        compute_crowd_velocities_into(
            &grid,
            &mut spatial_grid,
            &bodies,
            4.0,
            2.0,
            &mut scratch,
            &mut velocities,
        );
    }

    // 稳态热路径（Flow Field 目标更新 + 预算重建 + 1,024 实体分离与流场合成）严格零堆分配。
    let allocs = measure_thread_allocations(|| {
        grid.set_goals(&[GridCoord::new(96, 96)]);
        assert!(grid.rebuild_if_needed(DEFAULT_REBUILD_INTERVAL_TICKS * 2));
        compute_crowd_velocities_into(
            &grid,
            &mut spatial_grid,
            &bodies,
            4.0,
            2.0,
            &mut scratch,
            &mut velocities,
        );
    });
    assert_eq!(
        allocs, 0,
        "steady-state FlowField rebuild + 1024-body separation must perform 0 heap allocations"
    );
    assert_eq!(velocities.len(), 1024);
    assert!(velocities.iter().any(|v| v.length_squared() > 0.1));
}

#[test]
fn ac_nav_03_narrow_doorway_deadlock_orca_pullback_animation_link_and_wall_goal() {
    let radius = 0.4_f32;
    let doorway_asset = build_narrow_doorway_navmesh_asset(radius);
    assert!(doorway_asset.to_landmass_mesh().is_ok());

    let mut runtime = NavRuntime::new(radius);
    let _island = runtime
        .add_island(&doorway_asset, Vec3::ZERO, 0.0)
        .unwrap_or_else(|err| panic!("add doorway island failed: {err}"));
    runtime.step(1.0 / 60.0);

    // 1. ORCA `sample_point` 边界回拉：将越界与穿墙候选点确定性拉回合法多边形边界。
    let safe_anchor = Vec3::new(6.8, 0.0, 5.5);
    let outside_room = Vec3::new(-4.0, 0.0, 5.5);
    let clamped_outer = runtime.clamp_position_to_navmesh(outside_room, safe_anchor);
    assert!(
        runtime.sample_point(clamped_outer).is_ok(),
        "outer clamped point must lie on valid navmesh"
    );
    assert!(clamped_outer.x >= 0.0 - 1e-3);

    // 尝试跨过 X in [7, 9], Z = 5.5 的实心墙缝（非门洞区域）应被阻拦在左侧房间，禁止穿墙。
    let across_wall = Vec3::new(10.5, 0.0, 5.5);
    let clamped_wall = runtime.clamp_position_to_navmesh(across_wall, safe_anchor);
    assert!(
        runtime.sample_point(clamped_wall).is_ok(),
        "wall-clamped point must lie on valid navmesh"
    );
    assert!(
        clamped_wall.x <= 7.05,
        "agent must not tunnel across solid wall gap: clamped_wall={clamped_wall:?}"
    );

    // 2. 双 Agent 对向穿越 `2.2 * agent_radius` 窄门：触发 30-tick 破死锁并在 <= 180 tick 内双双通行且零越界。
    let agent_cfg = NavAgentConfig {
        radius,
        desired_speed: 3.5,
        max_speed: 4.5,
        target_reached_distance: Some(0.85),
    };
    let a1 = runtime.add_agent(Vec3::new(6.0, 0.0, 8.0), agent_cfg);
    let a2 = runtime.add_agent(Vec3::new(10.0, 0.0, 8.0), agent_cfg);
    runtime
        .set_agent_target(a1, Some(Vec3::new(10.0, 0.0, 8.0)))
        .unwrap_or_else(|err| panic!("set target a1 failed: {err}"));
    runtime
        .set_agent_target(a2, Some(Vec3::new(6.0, 0.0, 8.0)))
        .unwrap_or_else(|err| panic!("set target a2 failed: {err}"));

    let dt = 1.0 / 60.0;
    let min_body_dist = radius * 2.0;
    let mut completed_tick = None;

    for tick in 1_u32..=180 {
        runtime.step(dt);
        let mut p1 = runtime
            .integrate_agent_motion(a1, dt)
            .unwrap_or_else(|err| panic!("integrate a1 failed: {err}"));
        let mut p2 = runtime
            .integrate_agent_motion(a2, dt)
            .unwrap_or_else(|err| panic!("integrate a2 failed: {err}"));

        // 模拟 KCC 刚体互碰（窄门内禁止穿透重叠），迫使双方触发 30-tick 破死锁让行。
        let delta = Vec3::new(p2.x - p1.x, 0.0, p2.z - p1.z);
        let dist = delta.length();
        if dist < min_body_dist {
            let push_dir = if dist > 1e-5 {
                delta / dist
            } else {
                Vec3::new(1.0, 0.0, 0.0)
            };
            let half_overlap = (min_body_dist - dist) * 0.5;
            let v1 = runtime.desired_velocity(a1).unwrap_or(Vec3::ZERO);
            let v2 = runtime.desired_velocity(a2).unwrap_or(Vec3::ZERO);
            p1 = runtime
                .sync_agent_state_clamped(a1, p1 - push_dir * half_overlap, v1)
                .unwrap_or_else(|err| panic!("clamp a1 failed: {err}"));
            p2 = runtime
                .sync_agent_state_clamped(a2, p2 + push_dir * half_overlap, v2)
                .unwrap_or_else(|err| panic!("clamp a2 failed: {err}"));
        }

        assert!(
            runtime.sample_point(p1).is_ok(),
            "a1 escaped navmesh at tick {tick}: pos={p1:?}"
        );
        assert!(
            runtime.sample_point(p2).is_ok(),
            "a2 escaped navmesh at tick {tick}: pos={p2:?}"
        );

        if runtime.agent_state(a1) == Some(AgentState::ReachedTarget)
            && runtime.agent_state(a2) == Some(AgentState::ReachedTarget)
        {
            completed_tick = Some(tick);
            break;
        }
    }

    assert_eq!(DEADLOCK_STALL_TICKS, 30);
    assert!(
        runtime.deadlock_break_count() > 0,
        "expected narrow doorway head-on agents to trigger 30-tick deadlock breaker"
    );
    assert!(
        completed_tick.is_some_and(|t| t <= 180),
        "both agents must pass 2.2*r doorway within 180 ticks: completed_tick={completed_tick:?}, p1={:?}, p2={:?}, s1={:?}, s2={:?}",
        runtime.agent_position(a1),
        runtime.agent_position(a2),
        runtime.agent_state(a1),
        runtime.agent_state(a2),
    );
    assert!(
        runtime.agent_position(a1).is_some_and(|p| p.x > 9.0)
            && runtime.agent_position(a2).is_some_and(|p| p.x < 7.0),
        "both agents must fully exit doorway into opposite rooms"
    );

    // 3. AnimationLink 死亡取消与 PIE 退出路径均回落合法 NavMesh 点。
    let geom = build_courtyard_whitebox_geometry();
    let cfg = courtyard_bake_config();
    let courtyard_asset =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("courtyard bake failed: {err}"));
    let mut link_rt = NavRuntime::new(cfg.agent_radius);
    let _island2 = link_rt
        .add_island(&courtyard_asset, Vec3::ZERO, 0.0)
        .unwrap_or_else(|err| panic!("add island2 failed: {err}"));
    let _link = link_rt.add_animation_link(
        (Vec3::new(14.8, 0.0, 6.0), Vec3::new(14.8, 0.0, 10.0)),
        (Vec3::new(19.2, 2.5, 6.0), Vec3::new(19.2, 2.5, 10.0)),
        1,
        1.0,
        true,
    );
    link_rt.step(dt);

    let edit_agent = link_rt.add_agent(Vec3::new(12.5, 0.0, 8.0), agent_cfg);
    link_rt
        .set_agent_target(edit_agent, Some(Vec3::new(22.0, 2.5, 8.0)))
        .unwrap_or_else(|err| panic!("set target failed: {err}"));
    let before_pie_hash = link_rt.state_hash();
    link_rt.capture_pie_snapshot();

    let mut entered_traversing = false;
    for _ in 0..240 {
        link_rt.step(dt);
        if matches!(
            link_rt.agent_link_phase(edit_agent),
            Some(AnimationLinkPhase::Approaching { .. })
        ) {
            link_rt
                .begin_animation_link_traversal(edit_agent)
                .unwrap_or_else(|err| panic!("begin link failed: {err}"));
            let _ = link_rt
                .advance_animation_link_traversal(edit_agent, 0.4)
                .unwrap_or_else(|err| panic!("advance link failed: {err}"));
            entered_traversing = true;
            break;
        }
        let _ = link_rt.integrate_agent_motion(edit_agent, dt);
    }
    assert!(
        entered_traversing,
        "agent should enter AnimationLink traversal"
    );

    // 死亡取消路径：安全回落合法 NavMesh 且目标清零。
    let death_pos = link_rt
        .cancel_agent_for_death(edit_agent)
        .unwrap_or_else(|err| panic!("cancel for death failed: {err}"));
    assert!(
        link_rt.sample_point(death_pos).is_ok(),
        "death-canceled point must be valid on navmesh"
    );

    // PIE 退出路径：彻底清零并精确还原至进入 PIE 前的合法编辑态。
    link_rt.reset_pie_state();
    assert_eq!(link_rt.agent_count(), 0);
    link_rt.restore_pie_snapshot();
    assert_eq!(link_rt.state_hash(), before_pie_hash);
    link_rt.step(dt);
    let restored_pos = link_rt.agent_position(edit_agent).unwrap_or(Vec3::ZERO);
    assert!(
        link_rt.sample_point(restored_pos).is_ok(),
        "PIE-restored agent position must be valid on navmesh"
    );

    // 4. 目标置闭合墙内零 panic、BFS 代理格可达且轨迹方向翻转率 <= 2%。
    let mut ff = FlowFieldGrid::new(32, 32, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create grid: {err}"));
    ff.fill_rect_blocked(GridCoord::new(14, 14), GridCoord::new(18, 18), true);
    ff.set_goals(&[GridCoord::new(16, 16)]);
    ff.rebuild();
    assert!(
        !ff.resolved_goals().is_empty(),
        "goal inside wall must resolve to a walkable proxy cell via BFS"
    );
    let proxy = ff.resolved_goals()[0];
    assert!(ff.is_walkable(proxy));

    let mut cur = GridCoord::new(2, 2);
    let mut prev_dir: Option<FlowDir> = None;
    let mut total_steps = 0_u32;
    let mut reversals = 0_u32;
    while cur != proxy && total_steps < 100 {
        let dir = ff.flow_dir(cur).unwrap_or(FlowDir::ZERO);
        assert!(!dir.is_zero());
        if let Some(prev) = prev_dir {
            let dot =
                i32::from(prev.dx) * i32::from(dir.dx) + i32::from(prev.dy) * i32::from(dir.dy);
            if dot < 0 {
                reversals += 1;
            }
        }
        prev_dir = Some(dir);
        cur = GridCoord::new(
            (i64::from(cur.x) + i64::from(dir.dx)) as u32,
            (i64::from(cur.y) + i64::from(dir.dy)) as u32,
        );
        total_steps += 1;
    }
    assert_eq!(cur, proxy);
    let reversal_rate = f64::from(reversals) / f64::from(total_steps.max(1));
    assert!(
        reversal_rate <= 0.02,
        "direction reversal rate exceeded 2%: {reversal_rate:.4}"
    );
}

#[test]
fn pie_participant_roundtrip_resets_runtime_flow_field_and_scheduler() {
    // 1. NavRuntime PieParticipant
    let geom = build_courtyard_whitebox_geometry();
    let cfg = courtyard_bake_config();
    let asset =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("navmesh bake failed: {err}"));
    let mut runtime = NavRuntime::new(cfg.agent_radius);
    let _island = runtime
        .add_island(&asset, Vec3::ZERO, 0.0)
        .unwrap_or_else(|err| panic!("add island failed: {err}"));
    let edit_agent = runtime.add_agent(Vec3::new(3.0, 0.0, 3.0), NavAgentConfig::default());

    // 2. FlowFieldGrid PieParticipant
    let mut flow_field = FlowFieldGrid::new(16, 16, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("create flow field failed: {err}"));
    flow_field.set_goals(&[GridCoord::new(10, 10)]);
    flow_field.rebuild();

    // 3. StaggeredScheduler PieParticipant
    let mut scheduler = StaggeredScheduler::with_budget(8, 16)
        .unwrap_or_else(|err| panic!("create scheduler failed: {err}"));
    let candidates = [
        ScheduledEntity::new(0, 1),
        ScheduledEntity::new(1, 2),
        ScheduledEntity::new(2, 3),
    ];

    let before_hashes = [
        runtime.state_hash(),
        flow_field.state_hash(),
        scheduler.state_hash(),
    ];

    {
        let participants: &mut [&mut dyn PieParticipant] =
            &mut [&mut runtime, &mut flow_field, &mut scheduler];
        for participant in participants.iter_mut() {
            assert!(!participant.participant_name().is_empty());
            participant.capture_pie_snapshot();
        }
    }

    // 模拟 PIE 试玩期间的状态修改。
    let _pie_agent = runtime.add_agent(Vec3::new(12.0, 0.0, 12.0), NavAgentConfig::default());
    let _ = runtime.set_agent_target(edit_agent, Some(Vec3::new(13.0, 0.0, 13.0)));
    runtime.step(1.0 / 60.0);
    let _ = runtime.integrate_agent_motion(edit_agent, 1.0 / 60.0);

    flow_field.set_goals(&[GridCoord::new(2, 2)]);
    flow_field.rebuild();

    let _ = scheduler.select_next_due_entities(&candidates);
    let _ = scheduler.select_next_due_entities(&candidates);
    assert_eq!(scheduler.rotation_cursor(), 2);

    assert_ne!(runtime.state_hash(), before_hashes[0]);
    assert_ne!(flow_field.state_hash(), before_hashes[1]);
    assert_ne!(scheduler.state_hash(), before_hashes[2]);

    // 退出 PIE：先清零瞬态状态，验证全部彻底归零。
    runtime.reset_pie_state();
    flow_field.reset_pie_state();
    scheduler.reset_pie_state();

    assert_eq!(runtime.agent_count(), 0);
    assert_eq!(runtime.deadlock_break_count(), 0);
    assert!(flow_field.goals().is_empty());
    assert_eq!(flow_field.rebuild_count(), 0);
    assert!(flow_field.is_dirty());
    assert_eq!(scheduler.rotation_cursor(), 0);

    // 再逐项还原进入 PIE 前的编辑态快照，验证状态哈希 100% 字节一致。
    runtime.restore_pie_snapshot();
    flow_field.restore_pie_snapshot();
    scheduler.restore_pie_snapshot();

    assert_eq!(runtime.state_hash(), before_hashes[0]);
    assert_eq!(flow_field.state_hash(), before_hashes[1]);
    assert_eq!(scheduler.state_hash(), before_hashes[2]);
    assert_eq!(runtime.agent_count(), 1);
    assert_eq!(scheduler.rotation_cursor(), 0);
}

#[test]
fn flow_field_traversal_cost_zones_detour_clear_zero_alloc_and_pie_reset() {
    let build_corridor_grid = || -> FlowFieldGrid {
        let mut grid = FlowFieldGrid::new(12, 6, Vec2::ZERO, 1.0)
            .unwrap_or_else(|err| panic!("failed to create corridor grid: {err}"));
        // Block upper rows so only the direct corridor (y = 3) and side bypass (y = 1) exist.
        grid.fill_rect_blocked(GridCoord::new(0, 4), GridCoord::new(11, 5), true);
        grid.fill_rect_blocked(GridCoord::new(0, 0), GridCoord::new(11, 0), true);
        // Divider wall between the direct lane and the side bypass, with openings at x = 2 and 8.
        grid.fill_rect_blocked(GridCoord::new(3, 2), GridCoord::new(7, 2), true);
        grid.set_goals(&[GridCoord::new(10, 3)]);
        grid.rebuild();
        grid
    };

    let trace_path = |grid: &FlowFieldGrid, start: GridCoord, goal: GridCoord| -> Vec<GridCoord> {
        let mut cur = start;
        let mut path = vec![cur];
        for _ in 0..64 {
            if cur == goal {
                break;
            }
            let dir = grid.flow_dir(cur).unwrap_or(FlowDir::ZERO);
            assert!(
                !dir.is_zero(),
                "expected non-zero flow direction at {cur:?}"
            );
            cur = GridCoord::new(
                (i64::from(cur.x) + i64::from(dir.dx)) as u32,
                (i64::from(cur.y) + i64::from(dir.dy)) as u32,
            );
            assert!(
                grid.is_walkable(cur),
                "flow stepped onto blocked cell {cur:?}"
            );
            path.push(cur);
        }
        assert_eq!(cur, goal, "flow path must converge to goal {goal:?}");
        path
    };

    let start = GridCoord::new(1, 3);
    let goal = GridCoord::new(10, 3);

    // 1. Baseline without extra traversal costs takes the direct corridor (y = 3).
    let mut grid = build_corridor_grid();
    let baseline_path = trace_path(&grid, start, goal);
    assert!(
        baseline_path.iter().all(|c| c.y == 3),
        "baseline flow should follow direct corridor: {baseline_path:?}"
    );
    assert!(!grid.set_cell_traversal_cost(99, 99, 100));
    assert_eq!(grid.cell_traversal_cost(99, 99), None);

    // 2. Inject a high-cost hazard zone along the direct corridor; flow must detour via y = 1.
    for x in 4..=6 {
        assert!(grid.set_cell_traversal_cost(x, 3, 200));
        assert_eq!(grid.cell_traversal_cost(x, 3), Some(200));
    }
    grid.rebuild();

    let detour_path = trace_path(&grid, start, goal);
    assert!(
        detour_path.iter().any(|c| c.y == 1),
        "hazard zone should route flow through side bypass: {detour_path:?}"
    );
    assert!(
        detour_path
            .iter()
            .all(|c| !(c.y == 3 && (4..=6).contains(&c.x))),
        "detour path must avoid hazard cells: {detour_path:?}"
    );

    // Verify deterministic hash matches an independently built grid with identical hazard costs.
    let mut grid_clone = build_corridor_grid();
    for x in 4..=6 {
        assert!(grid_clone.set_cell_traversal_cost(x, 3, 200));
    }
    grid_clone.rebuild();
    assert_eq!(grid.deterministic_hash(), grid_clone.deterministic_hash());

    // 3. Steady-state cost update + rebuild + clear must perform zero heap allocations.
    let allocs = measure_thread_allocations(|| {
        assert!(grid.set_cell_traversal_cost(5, 3, 250));
        grid.rebuild();
        grid.clear_extra_costs();
        grid.rebuild();
    });
    assert_eq!(
        allocs, 0,
        "steady-state extra-cost update, clear, and rebuild must perform 0 heap allocations"
    );

    // Clearing extra costs restores the direct corridor.
    for x in 4..=6 {
        assert_eq!(grid.cell_traversal_cost(x, 3), Some(0));
    }
    let restored_path = trace_path(&grid, start, goal);
    assert!(
        restored_path.iter().all(|c| c.y == 3),
        "clearing extra costs should restore direct corridor: {restored_path:?}"
    );

    // 4. PIE snapshot / reset / restore roundtrip thoroughly clears and restores extra costs.
    assert!(grid.set_cell_traversal_cost(5, 3, 40));
    grid.rebuild();
    let pre_pie_hash = grid.state_hash();
    grid.capture_pie_snapshot();

    assert!(grid.set_cell_traversal_cost(4, 3, 300));
    assert!(grid.set_cell_traversal_cost(6, 3, 300));
    grid.rebuild();
    assert_ne!(grid.state_hash(), pre_pie_hash);

    grid.reset_pie_state();
    for x in 4..=6 {
        assert_eq!(
            grid.cell_traversal_cost(x, 3),
            Some(0),
            "PIE reset must zero all extra traversal costs"
        );
    }

    grid.restore_pie_snapshot();
    assert_eq!(grid.state_hash(), pre_pie_hash);
    assert_eq!(grid.cell_traversal_cost(5, 3), Some(40));
    assert_eq!(grid.cell_traversal_cost(4, 3), Some(0));
    assert_eq!(grid.cell_traversal_cost(6, 3), Some(0));
}

#[test]
fn flow_field_state_hash_all_zero_extra_cost_backward_compat() {
    let mut default_grid = FlowFieldGrid::new(10, 10, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create default grid: {err}"));
    default_grid.set_goals(&[GridCoord::new(9, 9)]);
    default_grid.rebuild();

    // Setting a non-zero extra cost and clearing it before rebuild yields the exact same
    // state_hash and deterministic_hash as an untouched default grid.
    let mut cleared_grid = FlowFieldGrid::new(10, 10, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create cleared grid: {err}"));
    cleared_grid.set_goals(&[GridCoord::new(9, 9)]);
    assert!(cleared_grid.set_cell_traversal_cost(4, 4, 80));
    assert_ne!(cleared_grid.state_hash(), default_grid.state_hash());
    cleared_grid.clear_extra_costs();
    cleared_grid.rebuild();
    assert_eq!(
        cleared_grid.deterministic_hash(),
        default_grid.deterministic_hash()
    );
    assert_eq!(cleared_grid.state_hash(), default_grid.state_hash());

    // Writing a non-zero extra cost on a fresh grid changes state_hash; zeroing it back
    // via set_cell_traversal_cost(..., 0) restores the original state_hash.
    let mut live_grid = FlowFieldGrid::new(10, 10, Vec2::ZERO, 1.0)
        .unwrap_or_else(|err| panic!("failed to create live grid: {err}"));
    let initial_state_hash = live_grid.state_hash();
    let initial_det_hash = live_grid.deterministic_hash();

    assert!(live_grid.set_cell_traversal_cost(5, 5, 120));
    assert_ne!(live_grid.deterministic_hash(), initial_det_hash);
    assert_ne!(live_grid.state_hash(), initial_state_hash);

    assert!(live_grid.set_cell_traversal_cost(5, 5, 0));
    assert_eq!(live_grid.deterministic_hash(), initial_det_hash);
    assert_eq!(live_grid.state_hash(), initial_state_hash);
}

#[test]
fn sample_link_arc_endpoints_symmetry_monotonic_apex_and_nan_safety() {
    let start = Vec3::new(0.0, 1.0, 0.0);
    let end = Vec3::new(10.0, 1.0, 0.0);
    let arc_height = 3.0_f32;

    // 1. Exact endpoint matching.
    let s0 = sample_link_arc(start, end, arc_height, 0.0);
    let s1 = sample_link_arc(start, end, arc_height, 1.0);
    assert_eq!(s0.position, start);
    assert_eq!(s1.position, end);
    assert!(s0.tangent.is_finite() && s0.tangent.y > 0.0);
    assert!(s1.tangent.is_finite() && s1.tangent.y < 0.0);

    // 2. Apex at t = 0.5 with strictly monotonic ascent/descent and symmetry around midpoint.
    let apex = sample_link_arc(start, end, arc_height, 0.5);
    assert!((apex.position - Vec3::new(5.0, 4.0, 0.0)).length() <= 1e-5);
    assert!((apex.tangent - Vec3::new(1.0, 0.0, 0.0)).length() <= 1e-5);

    let steps = 20_u32;
    let mut prev_y = s0.position.y;
    for i in 1..=10 {
        let t = i as f32 / steps as f32;
        let sample = sample_link_arc(start, end, arc_height, t);
        let mirror = sample_link_arc(start, end, arc_height, 1.0 - t);
        assert!(sample.position.is_finite() && sample.tangent.is_finite());
        assert!(
            sample.position.y > prev_y,
            "arc must ascend monotonically before apex at t={t}"
        );
        assert!(
            (sample.position.y - mirror.position.y).abs() <= 1e-5,
            "arc height must be symmetric around t=0.5: t={t}"
        );
        assert!(
            (sample.tangent.y + mirror.tangent.y).abs() <= 1e-5,
            "arc vertical tangent must be antisymmetric around t=0.5: t={t}"
        );
        assert!((sample.tangent.length() - 1.0).abs() <= 1e-5);
        prev_y = sample.position.y;
    }
    for i in 11..=steps {
        let t = i as f32 / steps as f32;
        let sample = sample_link_arc(start, end, arc_height, t);
        assert!(
            sample.position.y < prev_y,
            "arc must descend monotonically after apex at t={t}"
        );
        prev_y = sample.position.y;
    }

    // 3. Cross-level climb/zipline determinism and zero-height straight line.
    let low = Vec3::new(14.8, 0.0, 8.0);
    let high = Vec3::new(19.2, 2.5, 8.0);
    let mid_a = sample_link_arc(low, high, 1.25, 0.5);
    let mid_b = sample_link_arc(low, high, 1.25, 0.5);
    assert_eq!(mid_a, mid_b);
    assert!((mid_a.position.y - 2.5).abs() <= 1e-5);
    let straight_mid = sample_link_arc(low, high, 0.0, 0.5);
    assert!((straight_mid.position - low.lerp(high, 0.5)).length() <= 1e-5);

    // 4. Illegal input clamping and zero NaN/Inf across degenerate and non-finite inputs.
    let illegal_cases = [
        sample_link_arc(start, end, arc_height, -2.5),
        sample_link_arc(start, end, arc_height, 2.5),
        sample_link_arc(start, end, arc_height, f32::NAN),
        sample_link_arc(start, end, arc_height, f32::INFINITY),
        sample_link_arc(start, end, arc_height, f32::NEG_INFINITY),
        sample_link_arc(start, end, -5.0, 0.5),
        sample_link_arc(start, end, f32::NAN, 0.5),
        sample_link_arc(start, end, f32::INFINITY, 0.5),
        sample_link_arc(start, start, 0.0, 0.5),
        sample_link_arc(start, start, 2.0, 0.5),
        sample_link_arc(
            Vec3::new(f32::NAN, f32::INFINITY, 1.0),
            Vec3::new(2.0, f32::NEG_INFINITY, f32::NAN),
            1.5,
            0.3,
        ),
    ];
    for sample in illegal_cases {
        assert!(
            sample.position.is_finite(),
            "sampled position must never contain NaN/Inf: {sample:?}"
        );
        assert!(
            sample.tangent.is_finite(),
            "sampled tangent must never contain NaN/Inf: {sample:?}"
        );
    }
    assert_eq!(
        sample_link_arc(start, end, arc_height, -2.5).position,
        start
    );
    assert_eq!(sample_link_arc(start, end, arc_height, 2.5).position, end);
    assert_eq!(
        sample_link_arc(start, end, arc_height, f32::NAN).position,
        start
    );
    assert_eq!(
        sample_link_arc(start, end, arc_height, f32::INFINITY).position,
        end
    );
    assert_eq!(
        sample_link_arc(start, end, arc_height, f32::NEG_INFINITY).position,
        start
    );
}
