//! 导航子系统（L1 独立子系统）。
//!
//! 提供双轨确定性导航与轻量 AI 分帧调度原语：
//! 1. **全整数二维 Flow Field**：零浮点漂移多目标积分场与无切角流向场，支持固定帧刷新预算、
//!    不可达目标 BFS 代理格回退及与 `core::spatial` 零分配分离缓冲协同。
//! 2. **分层导航区域与编队槽位**：基于分块局部连通分量与跨块门户并查集的 `O(1)` 连通性缓存，
//!    以及楔形/方阵/圆形编队偏移生成与靠墙防重叠安全投影。
//! 3. **3D NavMesh**：基于 `rerecast 1.0.0`（`libm` 确定性）离线烘焙 `.navmesh` 资产，
//!    并集成 `landmass 0.9.3` 多 Agent 寻路、`dodgy_2d` ORCA 边界回拉、窄门 30-tick 破死锁
//!    与 `AnimationLink` 四态状态机。
//! 4. **分帧降频原语**：确定性 `(tick + entity_slot) % stride == 0` 调度器、平票优先级兜底
//!    与 `core::PieParticipant` 零泄漏生命周期管理。

pub mod flow_field;
pub mod formation;
pub mod navmesh;
pub mod region_graph;
pub mod scheduler;

pub use flow_field::{
    CARDINAL_COST, CrowdFlowScratch, DEFAULT_REBUILD_INTERVAL_TICKS, DEFAULT_WALKABLE_COST,
    DIAGONAL_COST, DirtyRegion, FlowDir, FlowFieldError, FlowFieldGrid, GridCoord, IMPASSABLE_CELL,
    UNREACHABLE_COST, combine_flow_and_separation, compute_crowd_velocities,
    compute_crowd_velocities_into,
};
pub use formation::{
    DEFAULT_FORMATION_SPACING, DEFAULT_MAX_PROJECTION_RADIUS_CELLS, FormationConfig,
    FormationPattern, FormationPlanner, FormationSlot, allocate_formation_slots,
    assign_units_to_slots_deterministic, generate_formation_offsets,
};
pub use landmass::{AgentState, ArchipelagoOptions, PointSampleDistance3d};
pub use navmesh::{
    AnimationLinkArcSample, AnimationLinkPhase, DEADLOCK_STALL_TICKS, NAVMESH_FORMAT_VERSION,
    NAVMESH_MAGIC, NavAgentConfig, NavMeshAsset, NavMeshBakeConfig, NavMeshError,
    NavMeshHeightAsset, NavMeshHeightPolygon, NavMeshInputGeometry, NavPathFallbackResult,
    NavPathStep, NavRuntime, YUpCoordinateSystem, bake_navmesh, sample_link_arc,
};
pub use region_graph::{
    DEFAULT_REGION_CHUNK_SIZE, HierarchicalRegionGraph, NO_REGION, RegionGraphError,
};
pub use scheduler::{ScheduledEntity, SchedulerError, StaggeredScheduler, is_due_on_tick};

use unbound_engine_core::{EngineApp, Plugin, Stage};

/// 导航子系统占位标识类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NavSubsystem;

/// 导航子系统引擎插件，将 3D `NavRuntime` 接入 `EngineApp` 的 `FixedUpdate` 阶段。
#[derive(Debug, Clone, Copy)]
pub struct NavPlugin {
    /// 默认代理半径（米），用于初始化 `NavRuntime` 的 `ArchipelagoOptions`。
    pub default_agent_radius: f32,
}

impl Default for NavPlugin {
    fn default() -> Self {
        Self {
            default_agent_radius: 0.4,
        }
    }
}

impl Plugin for NavPlugin {
    fn name(&self) -> &'static str {
        "unbound_engine_nav"
    }

    fn build(&self, app: &mut EngineApp) {
        if !app.resources().contains::<NavRuntime>() {
            app.insert_resource(NavRuntime::new(self.default_agent_radius));
        }
        app.add_system(Stage::FixedUpdate, "nav_runtime_step", |ctx| {
            let dt = ctx.time.fixed_dt;
            if let Some(runtime) = ctx.resources.get_mut::<NavRuntime>() {
                runtime.step(dt);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let subsystem = NavSubsystem;
        assert_eq!(subsystem, NavSubsystem);
    }

    #[test]
    fn nav_plugin_registers_runtime_and_steps_in_fixed_update() {
        let mut app = EngineApp::new();
        app.add_plugin(NavPlugin::default());
        app.initialize();
        app.step_fixed_ticks(3);
        let runtime = app.resources().get::<NavRuntime>();
        assert!(runtime.is_some());
    }
}
