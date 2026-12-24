//! `unbound-engine-nav` 纯 CPU 无头集成测试套件。
//!
//! 覆盖：
//! - 全整数 Flow Field（障碍绕行、多目标汇聚、不可达标记、目标落墙兜底、千级大群协同、双跑确定性）
//! - `rerecast 1.0.0`（`libm`）离线烘焙 3D 庭院白盒 `.navmesh` 资产与二进制持久化
//! - `landmass 0.9.3` 路径规划、`dodgy_2d` ORCA 避障与 `AnimationLink` 跨层及打断恢复
//! - 分帧降频原语在 100+ 实体下的负载均衡与确定性平票排序

use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_core::spatial::{CircleBody, SpatialHashGrid};
use unbound_engine_nav::{
    AgentState, AnimationLinkPhase, FlowDir, FlowFieldGrid, GridCoord, NavAgentConfig,
    NavMeshAsset, NavMeshBakeConfig, NavMeshInputGeometry, NavPathStep, NavRuntime,
    ScheduledEntity, StaggeredScheduler, UNREACHABLE_COST, bake_navmesh, compute_crowd_velocities,
    is_due_on_tick,
};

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
