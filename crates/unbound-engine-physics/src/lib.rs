pub mod buoyancy_drag;
pub mod buoyant_pontoon_stability_solver;
pub mod ccd_batch_query;
pub mod contact_impulse_router;
pub mod conveyor_belt_surface_solver;
pub mod destructible_structural_integrity_graph;
pub mod determinism;
pub mod explosion_blast_occlusion_solver;
pub mod fracture_debris_budget;
pub mod fracture_impulse_threshold_breaker;
pub mod grapple_tether_constraint_solver;
pub mod hinge_door_latch_torque_solver;
pub mod joints;
pub mod kcc;
pub mod kcc_locomotion;
pub mod layers;
pub mod materials;
pub mod plugin;
pub mod projectile_ballistics_stepper;
pub mod queries;
pub mod rope_pulley_tension_solver;
pub mod soft_body_chain;
pub mod spatial_query_solver;
pub mod spring_damper_suspension_equilibrium;
pub mod surface_friction_slip_solver;
pub mod swept;
pub mod time_machine;
pub mod trigger_volume;
pub mod types;
pub mod vehicle_raycast_suspension;
pub mod wind_vortex_field;
pub mod world;

pub use buoyancy_drag::{
    BodyEnvironmentForce, DEFAULT_AIR_DENSITY, DEFAULT_FULL_SUBMERSION_THRESHOLD,
    DEFAULT_GRAVITY_Y, DEFAULT_WATER_DENSITY, EnvironmentBodyId, EnvironmentBodySample,
    EnvironmentForceConfig, EnvironmentForceSolver, EnvironmentForceStepReport, EnvironmentZoneId,
    FORCE_QUANTIZATION_SCALE, FluidVolume, MAX_ANGULAR_SPEED, MAX_BODY_SPEED, MAX_BODY_VOLUME,
    MAX_BUOYANCY_SCALE, MAX_CROSS_SECTIONAL_AREA, MAX_DAMPING_COEFF, MAX_FLUID_DENSITY,
    MAX_NET_FORCE, MAX_NET_TORQUE, MAX_WIND_STRENGTH, MIN_SUBMERSION_ENTER_THRESHOLD,
    RATIO_QUANTIZATION_SCALE, SubmersionEvent, SubmersionEventKind, SubmersionState, VolumeShape,
    WindFalloff, WindFieldKind, WindForceField, ZoneBlendMode, digest_step_outputs,
    digest_step_outputs_hex, quantize_force_magnitude, quantize_submersion_ratio,
};
pub use buoyant_pontoon_stability_solver::{
    BUOYANT_PONTOON_STABILITY_SOLVER_HASH_DOMAIN, BuoyantPontoonStabilitySolver,
    DEFAULT_CAPSIZING_CONFIRM_TICKS, DEFAULT_CAPSIZING_TILT_THRESHOLD_BPS,
    DEFAULT_CAPSIZING_TORQUE_THRESHOLD_MN_MM, DEFAULT_HULL_WEIGHT_MN,
    DEFAULT_LISTING_TILT_THRESHOLD_BPS, DEFAULT_LISTING_TORQUE_THRESHOLD_MN_MM,
    DEFAULT_MAX_PONTOONS, DEFAULT_SUNK_BUOYANCY_RATIO_BPS, DEFAULT_SUNK_CONFIRM_TICKS,
    DEFAULT_TILT_DAMPING_BPS, DEFAULT_TORQUE_TO_TILT_DIVISOR, PONTOON_BPS_SCALE, PontoonId,
    PontoonOffsetMm, PontoonSolverError, PontoonSpec, PontoonStabilityConfig,
    PontoonStabilityState, PontoonStabilityStepReport, PontoonTickForce, WaterSurfaceInput,
};
pub use ccd_batch_query::{
    CcdBatchConfig, CcdBatchQueryPipeline, CcdBatchQueryRequest, CcdBatchTickReport,
    CcdColliderRecord, CcdColliderShape, CcdHitMode, CcdQueryError, CcdQueryFilter, CcdQueryKind,
    CcdQueryOutcome, CcdQueryResult, CcdSweepHit, DEFAULT_MAX_QUERIES_PER_TICK,
    NonFiniteInputPolicy, TOI_QUANTIZATION_SCALE, digest_ccd_batch_results,
    digest_ccd_batch_results_hex, quantize_toi,
};
pub use contact_impulse_router::{
    ContactImpulseRouter, ContactImpulseRouterConfig, ContactMotionKind, ContactPairKey,
    ContactPhase, ContactSeverity, ContactTickReport, DEFAULT_MAX_EVENTS_PER_TICK,
    IMPULSE_QUANTIZATION_SCALE, MaterialPairKey, MaterialPairRule, RawContactSample,
    RoutedContactEvent, SPEED_QUANTIZATION_SCALE, digest_routed_contact_events,
    digest_routed_contact_events_hex, quantize_impulse, quantize_speed,
};
pub use conveyor_belt_surface_solver::{
    CONVEYOR_BELT_SURFACE_SOLVER_HASH_DOMAIN, CONVEYOR_BPS_SCALE, ConveyorBeltSurfaceSolver,
    ConveyorSolverConfig, ConveyorSolverError, ConveyorSurfaceId, ConveyorSurfaceSpec, RiderBodyId,
    RiderCouplingResult, SurfaceContactSample, Vec3MmPerSec,
};
pub use destructible_structural_integrity_graph::{
    CollapseReport, DESTRUCTIBLE_STRUCTURAL_INTEGRITY_GRAPH_HASH_DOMAIN,
    DestructibleStructuralIntegrityGraph, StructuralGraphError, StructuralNodeId,
    StructuralNodeSpec,
};
pub use determinism::{
    DeterminismGuardError, det_acos, det_atan2, det_cos, det_extract_twist_angle,
    det_quat_from_axis_angle, det_sin, det_sqrt, is_enhanced_determinism_enabled,
    verify_feature_combination,
};
pub use explosion_blast_occlusion_solver::{
    BLAST_BPS_SCALE, BlastFalloffCurve, BlastImpulseOutput, BlastSolveSummary, BlastSpec,
    BlastTargetCandidate, DEFAULT_MAX_AFFECTED_TARGETS_CAP, DEFAULT_MAX_DELTA_VELOCITY_MM_S,
    DEFAULT_MAX_IMPULSE_NS_MILLI, DEFAULT_MIN_MASS_GRAMS,
    EXPLOSION_BLAST_OCCLUSION_SOLVER_HASH_DOMAIN, ExplosionBlastOcclusionSolver,
    ExplosionBlastSolverConfig, combine_effective_scale_bps, evaluate_blast_falloff_bps,
};
pub use fracture_debris_budget::{
    DEFAULT_CATEGORY_MAX_DEBRIS, DEFAULT_MAX_TOTAL_DEBRIS, DEFAULT_SLEEP_CONSECUTIVE_TICKS,
    DEFAULT_SLEEP_SPEED_SQ_THRESHOLD, DebrisBudgetConfig, DebrisBudgetError, DebrisCategoryId,
    DebrisEntry, DebrisId, DebrisPriority, DebrisSpawnOutcome, DebrisState, DebrisStepReport,
    FRACTURE_DEBRIS_BUDGET_HASH_DOMAIN, FractureDebrisBudget,
};
pub use fracture_impulse_threshold_breaker::{
    ActiveFragment, DEFAULT_CHILD_DAMAGE_CAPACITY_RETENTION_BPS,
    DEFAULT_CHILD_THRESHOLD_RETENTION_BPS, DEFAULT_DAMAGE_SCALE_BPS, DEFAULT_MAX_ACTIVE_FRAGMENTS,
    DEFAULT_MAX_EVENT_LOG_LEN, DEFAULT_MAX_FRACTURE_TIER, DEFAULT_MIN_IMPULSE_TO_DAMAGE_BPS,
    FRACTURE_BPS_SCALE, FRACTURE_IMPULSE_THRESHOLD_BREAKER_HASH_DOMAIN, FracturableBodySpec,
    FracturableBodyState, FractureBodyId, FractureBreakerConfig, FractureBreakerError,
    FractureBreakerStats, FractureEvent, FractureEventKind, FractureImpulseThresholdBreaker,
    FractureStepReport, FractureTriggerReason, FragmentEvictionReason, FragmentId, ImpulseSample,
};
pub use grapple_tether_constraint_solver::{
    GRAPPLE_TETHER_CONSTRAINT_SOLVER_HASH_DOMAIN, GrappleTetherConstraintSolver,
    TETHER_PERMILLE_SCALE, TetherBodySample, TetherError, TetherId, TetherSpec, TetherState,
    TetherStepOutput,
};
pub use hinge_door_latch_torque_solver::{
    DEFAULT_DAMPING_U_NM_PER_MRAD_TICK, DEFAULT_HINGE_DOOR_MAX_EVENT_LOG_LEN,
    DEFAULT_INERTIA_U_NM_PER_MRAD_TICK2, DEFAULT_LATCH_MAX_ANGLE_MRAD,
    DEFAULT_LATCH_MAX_ENGAGE_SPEED_MRAD_PER_TICK, DEFAULT_LATCH_MIN_ANGLE_MRAD,
    DEFAULT_MAX_ANGULAR_SPEED_MRAD_PER_TICK, DEFAULT_MAX_DOORS, DEFAULT_MAX_OPEN_ANGLE_MRAD,
    DEFAULT_OBSTRUCTION_REVERSE_TORQUE_THRESHOLD_U_NM, DEFAULT_REBOUND_RESTITUTION_BPS,
    DEFAULT_SAFE_REBOUND_MIN_SPEED_MRAD_PER_TICK, DEFAULT_SPRING_STIFFNESS_U_NM_PER_MRAD,
    DEFAULT_UNLOCK_TORQUE_THRESHOLD_U_NM, DoorLatchState, DoorObstructionInput, DoorStepOutcome,
    DoorTickInput, HINGE_DOOR_BPS_SCALE, HINGE_DOOR_LATCH_TORQUE_SOLVER_HASH_DOMAIN,
    HingeDoorEvent, HingeDoorEventKind, HingeDoorId, HingeDoorLatchTorqueSolver,
    HingeDoorSolverConfig, HingeDoorSolverError, HingeDoorSpec, HingeDoorState, HingeDoorStepInput,
    HingeDoorStepReport,
};
pub use joints::{
    BreakableConfig, JointBreakReason, JointBrokenEvent, JointConfig, JointConstraint,
    JointConstraintSet, JointId, JointKind, JointLimits, JointMotor, JointReactionTelemetry,
};
pub use kcc::{
    AutostepConfig, CharacterLength, CharacterMotorConfig, CharacterMotorInput,
    CharacterMotorState, KccCollision, KccConfig, KccInput, KccMoveResult, KccState,
    KccSurfaceTelemetry,
};
pub use kcc_locomotion::{
    KccLocomotionConfig, KccLocomotionInput, KccLocomotionSolver, KccLocomotionStepResult,
    MovingPlatformCarry, MovingPlatformCarryOutcome, SlopeClassification, StepProbe,
};
pub use layers::{CollisionLayer, TriggerEvent, TriggerPhase, TriggerVolumeTracker};
pub use materials::{CombineRule, PhysicsMaterial, PhysicsMaterialId, PhysicsMaterialTable};
pub use plugin::{DEFAULT_PHYSICS_EVENT_CAPACITY, PhysicsPlugin, physics_fixed_step};
pub use projectile_ballistics_stepper::{
    BALLISTICS_BPS_SCALE, BALLISTICS_MAX_BPS, BallisticsConfig, BallisticsEvent,
    DEFAULT_GRAVITY_MM_S2, DEFAULT_MAX_PROJECTILES, DEFAULT_MIN_SPEED_SQ, DRAG_TIME_SCALE,
    MILLI_SCALE, PROJECTILE_BALLISTICS_STEPPER_HASH_DOMAIN, ProjectileBallisticsStepper,
    ProjectileId, ProjectileSpec, ProjectileState, StopReason, SurfaceImpact, Vec3Milli,
};
pub use queries::{LineOfSightResult, SpatialQueryHelper};
pub use rope_pulley_tension_solver::{
    DEFAULT_MAX_PULLEYS_PER_SYSTEM, DEFAULT_MAX_ROPE_SYSTEMS, DEFAULT_PULLEY_DT_MS,
    DEFAULT_PULLEY_EQUILIBRIUM_ACCEL_TOLERANCE_MM_S2,
    DEFAULT_PULLEY_EQUILIBRIUM_VELOCITY_TOLERANCE_MM_S, DEFAULT_PULLEY_GRAVITY_MM_S2,
    DEFAULT_ROPE_PULLEY_MAX_EVENT_LOG_LEN, PulleyNodeId, PulleyNodeSpec, PulleyNodeState,
    ROPE_PULLEY_BPS_SCALE, ROPE_PULLEY_MILLI_SCALE, ROPE_PULLEY_TENSION_SOLVER_HASH_DOMAIN,
    RopeBreakReason, RopePulleyConfig, RopePulleyError, RopePulleyEvent, RopePulleyEventKind,
    RopePulleyStepInput, RopePulleyStepReport, RopePulleyTensionSolver, RopeSystemExternalInput,
    RopeSystemId, RopeSystemSpec, RopeSystemState, RopeSystemStatus, TENSION_WARNING_RATIO_BPS,
};
pub use soft_body_chain::{
    AngleLimitConstraint, ChainId, ChainNode, ChainState, DEFAULT_CHAIN_DAMPING,
    DEFAULT_CHAIN_GRAVITY, DEFAULT_CHAIN_MAX_SPEED, DEFAULT_CHAIN_SOLVER_ITERATIONS,
    DEFAULT_MAX_STRETCH_RATIO, DistanceConstraint, MAX_CHAIN_SOLVER_ITERATIONS,
    SOFT_BODY_CHAIN_HASH_DOMAIN, SoftBodyChainConfig, SoftBodyChainError, SoftBodyChainSolver,
    SoftBodyChainStepReport,
};
pub use spatial_query_solver::{
    CollisionFilterMask, CollisionMask, DeterministicQuerySolver, FilterMatchMode, QueryCollider,
    QueryPrimitive, RayQuery, ShapeSweepQuery, SpatialHit, SpatialHitSorter, SpatialQueryFilter,
    SpatialQueryReport, SweepShape, digest_spatial_hit, digest_spatial_hits,
    digest_spatial_hits_hex,
};
pub use spring_damper_suspension_equilibrium::{
    DEFAULT_EQUILIBRIUM_LOAD_TOLERANCE_MN, DEFAULT_EQUILIBRIUM_VELOCITY_TOLERANCE_MM_S,
    DEFAULT_MAX_SUSPENSION_CHANNELS, DEFAULT_SUSPENSION_DT_MS, DEFAULT_TARGET_SPRUNG_WEIGHT_MN,
    SPRING_DAMPER_SUSPENSION_EQUILIBRIUM_HASH_DOMAIN, SUSPENSION_BPS_SCALE, SUSPENSION_MILLI_SCALE,
    SpringDamperSuspensionEquilibrium, SuspensionChannelId, SuspensionChannelOutput,
    SuspensionChannelSpec, SuspensionContactState, SuspensionEquilibriumConfig,
    SuspensionEquilibriumError, SuspensionEquilibriumStepReport, SuspensionStepInput,
};
pub use surface_friction_slip_solver::{
    DEFAULT_DYNAMIC_MU_BPS, DEFAULT_GRIP_RECOVERY_RATE_BPS_PER_SEC,
    DEFAULT_GRIP_RECOVERY_SPEED_MM_S, DEFAULT_SLIP_ENTRY_SPEED_MM_S, DEFAULT_STATIC_MU_BPS,
    FRICTION_BPS_SCALE, FrictionRegime, MICROSECONDS_PER_SECOND,
    SURFACE_FRICTION_SLIP_SOLVER_HASH_DOMAIN, SlipStepInput, SlipStepOutput, SurfaceBodyId,
    SurfaceFrictionProfile, SurfaceFrictionSlipSolver, SurfaceMaterialId,
};
pub use time_machine::PhysicsTimeMachineRuntime;
pub use trigger_volume::{
    TriggerEntity, TriggerEntityId, TriggerShape, TriggerVolumeConfig, TriggerVolumeEvent,
    TriggerVolumeEventKind, TriggerVolumeFrameStats, TriggerVolumeId, TriggerVolumeStateMachine,
    TriggerVolumeStepReport, TriggerVolumeSummaryStats, digest_trigger_volume_events,
    digest_trigger_volume_events_hex,
};
pub use types::{
    ActiveContact, ActiveSensorOverlap, BatchCapsuleSweepQuery, BatchRaycastQuery,
    BatchRaycastResult, BatchShapecastQuery, BatchSphereSweepQuery, BatchSweepResult,
    CapsuleCastQuery, Collider, ColliderShape, CollisionEvent, CollisionEventKind, CollisionGroups,
    ContinuousSweepConfig, ExternalForce, OverlapHit, PhysicsConfig, PhysicsError,
    QueryFilterConfig, RaycastHit, RigidBody, RigidBodyType, SensorEvent, ShapecastHit,
    SphereCastHit, SphereCastQuery, SurfaceProbeHit, SweepHit, SweptMotionOutcome,
};
pub use vehicle_raycast_suspension::{
    VEHICLE_RAYCAST_SUSPENSION_HASH_DOMAIN, VehicleControlInput, VehicleRaycastSuspensionSolver,
    VehicleStepOutput, VehicleSuspensionConfig, WheelConfig, WheelContactSample, WheelForceOutput,
    WheelSide,
};
pub use wind_vortex_field::{
    BPS_SCALE, DEFAULT_MAX_NET_FORCE_MAGNITUDE, FalloffModel, FieldSampleResult, ForceFieldEmitter,
    ForceFieldKind, MAX_FORCE_FIELDS, Vec3Mm, WIND_VORTEX_FIELD_HASH_DOMAIN, WindVortexField,
    WindVortexFieldError, evaluate_falloff_bps, evaluate_gust_multiplier_bps, isqrt_u128,
};
pub use world::{MAX_PHYSICS_SNAPSHOT_BYTES, PhysicsWorld, StepEvents};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PhysicsSubsystem;

#[cfg(test)]
mod tests {
    use super::PhysicsSubsystem;
    use crate::determinism::{
        DeterminismGuardError, det_extract_twist_angle, det_quat_from_axis_angle,
        is_enhanced_determinism_enabled, verify_feature_combination,
    };
    use crate::kcc::{KccConfig, KccState};
    use glam::Vec3;
    use unbound_engine_core::FixedTimestepClock;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = PhysicsSubsystem;
        let clock = FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
        assert_eq!(
            is_enhanced_determinism_enabled(),
            cfg!(feature = "enhanced-determinism")
        );
    }

    #[test]
    fn determinism_guard_rejects_simd8_with_enhanced_determinism() {
        assert_eq!(
            verify_feature_combination(&["enhanced-determinism", "serde-serialize"]),
            Ok(())
        );
        assert_eq!(
            verify_feature_combination(&["enhanced-determinism", "simd8"]),
            Err(DeterminismGuardError::ConflictingSimd8AndDeterminism)
        );
        assert_eq!(
            verify_feature_combination(&["serde-serialize"]),
            Err(DeterminismGuardError::MissingEnhancedDeterminism)
        );
    }

    #[test]
    fn det_extract_twist_angle_handles_positive_negative_and_antipodal() {
        let q_pos = det_quat_from_axis_angle(Vec3::Y, 0.42);
        let q_neg = det_quat_from_axis_angle(Vec3::Y, -0.75);
        let q_anti = -q_pos;

        assert!((det_extract_twist_angle(q_pos, Vec3::Y) - 0.42).abs() < 1.0e-5);
        assert!((det_extract_twist_angle(q_neg, Vec3::Y) + 0.75).abs() < 1.0e-5);
        assert!((det_extract_twist_angle(q_anti, Vec3::Y) - 0.42).abs() < 1.0e-5);
    }

    #[test]
    fn kcc_coyote_time_and_jump_buffer_integer_tick_window() {
        let config = KccConfig::default();

        let mut state_ok = KccState {
            grounded: true,
            ..KccState::default()
        };
        assert!(!state_ok.tick_jump_window(&config, false));
        state_ok.grounded = false;
        for _ in 0..5 {
            assert!(!state_ok.tick_jump_window(&config, false));
        }
        assert!(state_ok.tick_jump_window(&config, true));
        assert_eq!(state_ok.coyote_ticks_remaining, 0);
        assert_eq!(state_ok.jump_buffer_ticks_remaining, 0);
        assert_eq!(
            state_ok.suppress_snap_ticks,
            config.suppress_snap_on_jump_ticks
        );

        let mut state_late = KccState {
            grounded: true,
            ..KccState::default()
        };
        assert!(!state_late.tick_jump_window(&config, false));
        state_late.grounded = false;
        for _ in 0..6 {
            assert!(!state_late.tick_jump_window(&config, false));
        }
        assert!(!state_late.tick_jump_window(&config, true));

        let mut buf_ok = KccState::default();
        assert!(!buf_ok.tick_jump_window(&config, true));
        for _ in 0..6 {
            assert!(!buf_ok.tick_jump_window(&config, false));
        }
        buf_ok.grounded = true;
        assert!(buf_ok.tick_jump_window(&config, false));

        let mut buf_late = KccState::default();
        assert!(!buf_late.tick_jump_window(&config, true));
        for _ in 0..7 {
            assert!(!buf_late.tick_jump_window(&config, false));
        }
        buf_late.grounded = true;
        assert!(!buf_late.tick_jump_window(&config, false));
    }
}
