pub mod area_flags;
pub mod avoidance;
pub mod avoidance_ext;
pub mod cover_point_evaluator;
pub mod crowd_orca;
pub mod dynamic_obstacle;
pub mod flow_field;
pub mod formation;
pub mod nav_chokepoint_queue_arbiter;
pub mod nav_congestion_reroute_planner;
pub mod nav_door_clearance_reservation_arbiter;
pub mod nav_dynamic_bridge_gate_arbiter;
pub mod nav_elevator_platform_boarding_scheduler;
pub mod nav_escort_leash_tether_planner;
pub mod nav_flank_slot_allocator;
pub mod nav_formation_slot_rebalancer;
pub mod nav_jump_link_reservation;
pub mod nav_ladder_climb_slot_arbiter;
pub mod nav_patrol_waypoint_dwell_scheduler;
pub mod navmesh;
pub mod off_mesh_link;
pub mod path_corridor;
pub mod patrol_route_scheduler;
pub mod region_graph;
pub mod scheduler;
pub mod tactical_influence;
pub mod tiled_navmesh;
pub mod waypoint_turn_radius_smoother;

pub use area_flags::{
    MAX_NAV_AREA_ID, MAX_NAV_AREAS, NAV_AREA_COST_IMPASSABLE, NAV_AREA_COST_MIN_WALKABLE,
    NAV_AREA_COST_UNIT, NavAreaCostTable, NavAreaError, NavAreaGrid, NavAreaId, NavAreaMask,
};
pub use avoidance::{
    AvoidanceAgent, AvoidanceScratch, DeterministicLocalAvoidanceSolver, LocalAvoidanceConfig,
};
pub use avoidance_ext::{
    AvoidanceAgentState, AvoidanceExtConfig, AvoidancePriority, AvoidanceSolveOutcome,
    PriorityAvoidanceScratch, solve_priority_avoidance, solve_priority_avoidance_into,
};
pub use cover_point_evaluator::{
    CoverEvalConfig, CoverHeight, CoverOccupancy, CoverOccupantId, CoverPoint, CoverPointError,
    CoverPointEvaluator, CoverPointId, CoverQueryFilter, CoverScoreBreakdown, CoverVisibilityHit,
    DEFAULT_COVER_CELL_SIZE, MAX_COVER_POINTS, MIN_NORMAL_LEN_SQ, ThreatId, ThreatSource,
};
pub use crowd_orca::{
    OrcaAgent, OrcaAgentId, OrcaAgentStepResult, OrcaConfig, OrcaCrowdSolver, OrcaDeadlockStatus,
    OrcaHalfPlane, OrcaObstacleId, OrcaStaticSegment, OrcaStepReport,
};
pub use dynamic_obstacle::{
    DynamicObstacle, DynamicObstacleBatch, DynamicObstacleChange, DynamicObstacleChangeKind,
    DynamicObstacleError, DynamicObstacleId, DynamicObstacleRegistry, DynamicObstacleShape,
    InvalidationReason, PathInvalidationPlanner, PathInvalidationReport, ReplanMode, ReplanOutcome,
    SegmentInvalidation, StaticNavGrid,
};
pub use flow_field::{
    CARDINAL_COST, CrowdFlowScratch, DEFAULT_REBUILD_INTERVAL_TICKS, DEFAULT_WALKABLE_COST,
    DIAGONAL_COST, DirtyRegion, FlowDir, FlowFieldError, FlowFieldGrid, GridCoord, IMPASSABLE_CELL,
    UNREACHABLE_COST, combine_flow_and_separation, compute_crowd_velocities,
    compute_crowd_velocities_into,
};
pub use formation::{
    DEFAULT_FORMATION_SPACING, DEFAULT_MAX_PROJECTION_RADIUS_CELLS, FormationConfig,
    FormationPattern, FormationPlanner, FormationSlot, allocate_formation_slots,
    assign_units_to_slots_deterministic, assign_units_to_slots_deterministic_into,
    generate_formation_offsets, generate_formation_offsets_into,
};
pub use landmass::{AgentState, ArchipelagoOptions, PointSampleDistance3d};
pub use nav_chokepoint_queue_arbiter::{
    ChokepointConfig, ChokepointDecision, ChokepointError, ChokepointId, NavChokepointQueueArbiter,
    TransitRequest, TraversalDirection,
};
pub use nav_congestion_reroute_planner::{
    BASELINE_COST_MULTIPLIER_BPS, CongestionConfig, CorridorEdgeId, CorridorSpec, NavAgentId,
    NavCongestionReroutePlanner, RerouteDirective,
};
pub use nav_door_clearance_reservation_arbiter::{
    DoorActiveReservationSnapshot, DoorArbiterStats, DoorArbiterTickReport, DoorClearanceConfig,
    DoorClearanceDecision, DoorClearanceError, DoorPassageRequest, DoorQueuedAgentSnapshot,
    DoorTraversalDirection, DoorwayId, DoorwayStatusSnapshot, NavDoorClearanceReservationArbiter,
};
pub use nav_dynamic_bridge_gate_arbiter::{
    BridgeArbiterDecision, BridgeGateConfig, BridgeGateError, BridgeGateId, BridgeGateState,
    BridgePassageRequest, BridgeTickReport, NavDynamicBridgeGateArbiter, RerouteReason,
};
pub use nav_elevator_platform_boarding_scheduler::{
    BoardingAgentPhase, BoardingAgentSnapshot, BoardingCallRequest, BoardingCancelOutcome,
    BoardingDecision, ElevatorBoardingError, ElevatorBoardingStats, ElevatorBoardingTickReport,
    ElevatorPlatformConfig, ElevatorPlatformId, NavElevatorPlatformBoardingScheduler,
    PlatformDoorPhase, PlatformStatusSnapshot, PlatformStopId, PlatformStopSpec,
    PlatformTravelDirection,
};
pub use nav_escort_leash_tether_planner::{
    EscortAgentId, EscortDirective, EscortLeashConfig, EscortLeashError, EscortLeashState,
    LeaderId, NavEscortLeashTetherPlanner, Pos3Mm,
};
pub use nav_flank_slot_allocator::{
    FULL_CIRCLE_MDEG, FlankRingConfig, FlankSlotAssignment, NavFlankSlotAllocator, SlotRingTier,
    TRIG_SCALE,
};
pub use nav_formation_slot_rebalancer::{
    FormationRebalanceError, FormationSlotId, FormationSlotSpec, NavFormationSlotRebalancer,
    SlotAssignment, SquadMemberId, SquadMemberState,
};
pub use nav_jump_link_reservation::{
    LinkReservationPolicy, LinkReservationPolicyError,
    LinkTraversalDirection as JumpLinkTraversalDirection, MAX_LINK_QUEUE_LEN, MAX_MANAGED_LINKS,
    NavJumpLinkReservation, ReservationDecision, ReservationGrant, ReservationRejectReason,
    ReservationRequest,
};
pub use nav_ladder_climb_slot_arbiter::{
    LadderAgentStatus, LadderArbiterStats, LadderArbiterTickReport, LadderChannelConfig,
    LadderChannelId, LadderChannelSnapshot, LadderChannelStats, LadderClimbDirection,
    LadderClimbError, LadderClimberSnapshot, LadderProgressOutcome, LadderQueuedAgentSnapshot,
    LadderSlotDecision, LadderSlotRequest, LadderYieldReason, NavLadderClimbSlotArbiter,
};
pub use nav_patrol_waypoint_dwell_scheduler::{
    DEFAULT_PATROL_DWELL_EVENT_LOG_CAPACITY, NavPatrolWaypointDwellScheduler,
    PatrolDwellAgentState, PatrolDwellDirection, PatrolDwellError, PatrolDwellEvent,
    PatrolDwellEventKind, PatrolDwellMode, PatrolDwellPhase, PatrolDwellRoute, PatrolDwellRouteId,
    PatrolDwellTickReport, PatrolDwellWaypoint, PatrolInterruptReason, PatrolPointMm,
    PatrolResumePolicy, PatrolSuspensionState,
};
pub use navmesh::{
    AnimationLinkArcSample, AnimationLinkPhase, DEADLOCK_STALL_TICKS, NAVMESH_CHECKSUM_LEN,
    NAVMESH_FORMAT_VERSION, NAVMESH_HEADER_SIZE, NAVMESH_MAGIC, NavAgentConfig, NavMeshAsset,
    NavMeshAssetHeader, NavMeshBakeConfig, NavMeshError, NavMeshHeightAsset, NavMeshHeightPolygon,
    NavMeshInputGeometry, NavPathFallbackResult, NavPathStep, NavRuntime, YUpCoordinateSystem,
    bake_navmesh, sample_link_arc,
};
pub use off_mesh_link::{
    AgentLinkCapabilities, LinkDirection, LinkTraversalCost, LinkTraversalDirection,
    NavIslandGraph, NavIslandId, NavIslandNode, NavLayerId, NavNodeId, NavWalkEdge, OffMeshLink,
    OffMeshLinkEndpoint, OffMeshLinkError, OffMeshLinkId, OffMeshLinkKind, OffMeshLinkKindMask,
    OffMeshLinkPlanner, OffMeshLinkRegistry, OffMeshLinkSegment, StitchedNavPath,
    StitchedNavSegment, WalkSegment,
};
pub use path_corridor::{
    CorridorAgentId, CorridorCorner, CorridorCornerKind, CorridorInvalidationReport,
    CorridorMoveOutcome, CorridorMoveStatus, CorridorNavTopology, CorridorOffMeshTransition,
    CorridorOptimizationOutcome, CorridorPolyId, CorridorPolygon, CorridorPortal, PathCorridor,
    PathCorridorConfig, PathCorridorError, PathCorridorManager, QuantizedPoint3,
};
pub use patrol_route_scheduler::{
    PatrolAgentId, PatrolAgentState, PatrolAnchorPolicy, PatrolDirection, PatrolLoopMode,
    PatrolPhase, PatrolReturnAnchor, PatrolRoute, PatrolRouteId, PatrolRouteScheduler,
    PatrolSchedulerError, PatrolTransitionEvent, PatrolWaypoint,
};
pub use region_graph::{
    DEFAULT_REGION_CHUNK_SIZE, HierarchicalRegionGraph, NO_REGION, RegionGraphError,
};
pub use scheduler::{ScheduledEntity, SchedulerError, StaggeredScheduler, is_due_on_tick};
pub use tactical_influence::{
    ChannelValueRange, DiffusionNeighborhood, GridRect, INFLUENCE_SCALE, InfluenceChannelConfig,
    InfluenceChannelId, InfluenceEmitter, InfluenceEmitterId, InfluenceEmitterShape,
    MAX_INFLUENCE_CHANNELS, MAX_INFLUENCE_EMITTERS, MAX_INFLUENCE_GRID_CELLS,
    MAX_INFLUENCE_RADIUS_CELLS, MAX_INFLUENCE_VALUE, MAX_QUERY_WEIGHT, MIN_INFLUENCE_VALUE,
    MIN_QUERY_WEIGHT, RegionInfluenceStats, TacticalCellFilter, TacticalInfluenceError,
    TacticalInfluenceGrid, TacticalQueryResult, TacticalQuerySpec, TacticalScoredCell,
};
pub use tiled_navmesh::{
    DEFAULT_TILE_SIZE_CELLS, DynamicNavObstacle, NavTileCoord, NavWorldBounds, TileRebakeReport,
    TiledNavMesh, TiledNavMeshConfig,
};
pub use waypoint_turn_radius_smoother::{
    CornerSmoothMode, NavPointMm, SmoothedPathResult, TurnSmootherConfig,
    WaypointTurnRadiusSmoother,
};

use unbound_engine_core::{EngineApp, Plugin, Stage};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NavSubsystem;

#[derive(Debug, Clone, Copy)]
pub struct NavPlugin {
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
