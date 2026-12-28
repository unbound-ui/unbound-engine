pub mod additive_blend_mask;
pub mod anim_blend_layer_weight_governor;
pub mod anim_event_marker_window_evaluator;
pub mod anim_root_motion_step_accumulator;
pub mod blend_tree;
pub mod clip;
pub mod curve;
pub mod error;
pub mod event_track;
pub mod facial_blendshape_channel_mixer;
pub mod foot_locking_solver;
pub mod gltf_loader;
#[cfg(feature = "gpu-skinning")]
pub mod gpu_bridge;
pub mod graph_compiler;
pub mod graph_runtime;
pub mod graph_schema;
pub mod graph_validator;
pub mod hit_reaction_impulse_blender;
pub mod ik;
pub mod ik_hand_placement_reach_governor;
pub mod inertialize;
pub mod look_at_aim_solver;
pub mod mixer;
pub mod motion_matching;
pub mod motion_warp_target_aligner;
pub mod plugin;
pub mod pose;
pub mod pose_lod_update_budgeter;
pub mod procedural_recoil_spring_solver;
pub mod ragdoll_blend_recovery_governor;
pub mod root_motion;
pub mod root_motion_timeline;
pub mod skeleton;
pub mod snapshot;
pub mod spring_bone;
pub mod state_machine;
pub mod sync_group;
pub mod turn_in_place_yaw_trigger;
pub mod tween;

pub use additive_blend_mask::{
    AdditiveBlendMaskError, BoneHierarchyTable, BoneMaskBuilder, HierarchicalBoneMask,
    LAYERED_BLEND_SNAPSHOT_VERSION, LayeredBlendOrderKey, LayeredPoseBlendOutput,
    LayeredPoseBlendSnapshot, LayeredPoseBlendSolver, MAX_WEIGHT_BPS, PoseBlendLayer,
    align_quat_hemisphere, blake3_layered_pose_hash, canonicalize_hemisphere_quat,
    sanitize_weight_f32, stable_bone_id_from_name, weight_bps_to_f32, weight_f32_to_bps,
};
pub use anim_blend_layer_weight_governor::{
    ANIM_BLEND_LAYER_WEIGHT_GOVERNOR_HASH_DOMAIN, AnimBlendLayerWeightGovernor,
    BLEND_LAYER_DEFAULT_CULL_THRESHOLD_BPS, BLEND_LAYER_DEFAULT_MAX_LAYERS,
    BLEND_LAYER_DEFAULT_MAX_STEP_DT_MS, BLEND_LAYER_WEIGHT_BPS_MAX, BLEND_LAYER_WEIGHT_BPS_SCALE,
    BlendLayerEffectiveWeight, BlendLayerGovernorConfig, BlendLayerGovernorError, BlendLayerId,
    BlendLayerKind, BlendLayerSpec, BlendLayerState, BlendLayerWeightSnapshot,
    BlendTransitionCurve, BlendTransitionPolicy, WeightNormalizationMode,
    evaluate_transition_curve_bps, lerp_weight_bps,
};
pub use anim_event_marker_window_evaluator::{
    ANIM_EVENT_MARKER_WINDOW_EVALUATOR_HASH_DOMAIN, AnimEventMarkerWindowEvaluator,
    EVENT_WINDOW_DEFAULT_MAX_CLIPS, EVENT_WINDOW_DEFAULT_MAX_LOOPS_PER_STEP,
    EVENT_WINDOW_DEFAULT_MAX_MARKERS_PER_CLIP, EVENT_WINDOW_DEFAULT_MAX_TRACKS,
    EVENT_WINDOW_WEIGHT_BPS_SCALE, EventClipId, EventClipSpec, EventEvalStepOutput, EventMarkerId,
    EventMarkerKind, EventMarkerSpec, EventPlaybackDirection, EventPlaybackMode, EventTagId,
    EventTrackConfig, EventTrackId, EventTrackState, EventTrackStep, EventTriggerPhase,
    EventWindowEvaluatorConfig, EventWindowEvaluatorError, TriggeredAnimEvent,
};
pub use anim_root_motion_step_accumulator::{
    ANIM_ROOT_MOTION_STEP_ACCUMULATOR_HASH_DOMAIN, AnimRootMotionStepAccumulator,
    ROOT_MOTION_DEFAULT_MAX_SCALE_BPS, ROOT_MOTION_MICRONS_PER_METER, ROOT_MOTION_SCALE_BPS_ONE,
    ROOT_MOTION_YAW_FULL_TURN_MDEG, ROOT_MOTION_YAW_HALF_TURN_MDEG, RootMotionChannelControl,
    RootMotionChannelState, RootMotionEntityId, RootMotionLoopBoundarySample, RootMotionStepConfig,
    RootMotionStepDelta, RootMotionStepError, RootMotionVec3Um, normalize_root_yaw_mdeg,
    shortest_root_yaw_delta_mdeg,
};
pub use blend_tree::{
    BlendSample1D, BlendSample2D, BlendSampleWeight, BlendSpace1D, BlendTree1D, BlendTree2D,
    blend_clips_weighted, blend_clips_weighted_into,
};
pub use clip::{
    AnimationClip, AnimationEventMarker, CubicQuatKeyframe, CubicVec3Keyframe, Interpolation,
    JointChannel, QuatTrack, Vec3Track,
};
pub use curve::{
    AnimationCurve, CurveExtrapolation, CurveInterpolation, CurveValue, Keyframe, ScalarCurve,
    Vec2Curve, Vec3Curve, Vec4Curve,
};
pub use error::AnimationError;
pub use event_track::{
    AnimEventPayload, AnimNotifyPhase, AnimationEvent, AnimationEventTrack, AnimationNotifyState,
    EventTriggerCursor, NotifyEndReason,
};
pub use facial_blendshape_channel_mixer::{
    FACIAL_BLENDSHAPE_MIXER_HASH_DOMAIN, FACIAL_WEIGHT_BPS_SCALE, FacialBlendshapeChannelMixer,
    FacialChannelDiagnostic, FacialChannelId, FacialChannelSpec, FacialLayerBlendMode,
    FacialLayerId, FacialLayerKind, FacialLayerSpec, FacialMixStepOutput, FacialMixerConfig,
    FacialMixerError, FacialMutexGroupDiagnostic, FacialMutexGroupId, FacialMutexGroupSpec,
    MutexSuppressionPolicy,
};
pub use foot_locking_solver::{
    FOOT_LOCKING_HASH_DOMAIN, FOOT_LOCKING_SNAPSHOT_VERSION, FootId, FootLockBlendCurve,
    FootLockConfig, FootLockError, FootLockOutput, FootLockPhase, FootLockSample, FootLockSnapshot,
    FootLockState, FootLockStepReport, FootLockingSolver,
};
pub use gltf_loader::{GltfAnimationAsset, load_gltf_bytes, load_gltf_with_buffers};
#[cfg(feature = "gpu-skinning")]
pub use gpu_bridge::{
    MAT3X4_BYTE_SIZE, Mat3x4, RecordingSkinningSink, SkinAabb, SkinBoundsConfig,
    SkinPaletteAllocation, SkinVertex, SkinnedEntitySubmission, SkinningBatch, SkinningPaletteSink,
    Unbound3dBoundsMode, matrices_as_ssbo_bytes, pack_pose_mat3x4, pack_pose_mat3x4_into,
    pose_joint_world_aabb, resolve_unbound3d_bounds_mode, resolve_world_culling_bounds,
    skin_vertex_mat3x4,
};
pub use graph_compiler::{
    AnimGraphError, AnimGraphEvalSnapshot, AnimGraphEvalState, AnimGraphStepOutput,
    CompiledAnimGraph, CompiledClipSlot, CompiledConditionExpr, CompiledCrossFade,
    CompiledMachineId, CompiledMaskId, CompiledNodeId, CompiledParamId, CompiledPoseNode,
    CompiledState, CompiledStateId, CompiledStateMachine, CompiledTransition, EmittedGraphEvent,
    StateMachineEvalState, compile_anim_graph, compute_structure_hash,
};
pub use graph_runtime::{
    AnimGraphEvalScratch, AnimGraphRuntime, AnimGraphRuntimeStepOutput, AnimGraphStepSummary,
    CrossFadeRuntime, E_AG_HOT_RELOAD_ORPHAN_STATE, GraphHotReloadOrphanPolicy, HotReloadError,
    HotReloadReport, I_AG_HOT_RELOAD_CROSSFADE_ENDED, I_AG_HOT_RELOAD_PARAM_DROPPED,
    I_AG_HOT_RELOAD_PARAM_RETYPED, NodePlaybackRuntime, SampleCursorState, StateMachineRuntime,
    W_AG_HOT_RELOAD_ORPHAN_RESET,
};
pub use graph_schema::{
    ANIM_GRAPH_SCHEMA_VERSION, ANIM_GRAPH_STRUCTURE_HASH_DOMAIN, AnimGraphAsset, AnimGraphAssetDef,
    AnimGraphStateDef, AnimParamDef, AnimParamKind, AnimParamLiteral, BlackboardParamBindingDef,
    BlackboardParamConversion, Blend1DSampleDef, Blend2DSampleDef, BlendEventMode, BlendSyncMode,
    BoneMaskDef, GraphTransitionDef, MAX_COND_EXPR_DEPTH, MAX_SUB_STATE_MACHINE_DEPTH,
    MAX_TRANSITIONS_PER_TICK, PoseNodeDef, StateEventEmitDef, StateMachineDef,
    TransitionConditionExpr, TwoBoneIkNodeDef,
};
pub use graph_validator::{
    DiagnosticSeverity, E_AG_DANGLING_REF, E_AG_DEPTH_OR_BUDGET_EXCEEDED, E_AG_NON_FINITE_FLOAT,
    E_AG_PARAM_TYPE_MISMATCH, E_AG_POSE_DAG_CYCLE, E_AG_SCHEMA_VERSION,
    E_AG_ZERO_TIME_TRANSITION_CYCLE, GraphDiagnostic, GraphValidationReport,
    W_AG_AMBIGUOUS_PRIORITY, W_AG_UNREACHABLE_STATE, validate_anim_graph,
};
pub use hit_reaction_impulse_blender::{
    BoneId, BoneImpulseRule, EulerMilliDeg, HIT_REACTION_BPS_SCALE, HIT_REACTION_DIR_SCALE,
    HIT_REACTION_HASH_DOMAIN, HitImpulseRequest, HitReactionConfig, HitReactionImpulseBlender,
    HitReactionSnapshot, HitZoneId, MAX_HIT_ZONES, MAX_RULES_PER_ZONE, PoiseState,
};
pub use ik::{
    DEFAULT_FABRIK_MAX_ITERATIONS, DEFAULT_FABRIK_TOLERANCE, FabrikConfig, FabrikSolution,
    FabrikSolver, JointAngleLimit, LookAtInput, LookAtSolution, MAX_FABRIK_ITERATIONS_CAP,
    MIN_FABRIK_TOLERANCE, TwoBoneIkInput, TwoBoneIkSolution, solve_fabrik, solve_look_at,
    solve_two_bone_ik,
};
pub use ik_hand_placement_reach_governor::{
    HandPlacementStepOutput, HandPlacementTarget, HandReachClampReason, HandReachConfig,
    HandReachState, HandReachTickReport, HandSide, IK_HAND_PLACEMENT_HASH_DOMAIN,
    IK_HAND_WEIGHT_BPS_SCALE, IkHandPlacementError, IkHandPlacementReachGovernor,
    MAX_ELBOW_ABDUCTION_CAP_MDEG, MillimeterVec3,
};
pub use inertialize::{
    InertializeCurve, Inertializer, JointVelocity, apply_axis_angle_offset, blake3_pose_hash,
    shortest_arc_axis_angle,
};
pub use look_at_aim_solver::{
    AimChainConfig, AimEntityOutput, AimEntityState, AimJointConfig, AimJointDelta, AimJointState,
    AimTargetRequest, LOOK_AT_AIM_HASH_DOMAIN, LookAtAimSnapshot, LookAtAimSolver,
    MAX_AIM_ENTITIES, MAX_AIM_JOINTS, MILLIDEG_FULL_TURN, MILLIDEG_HALF_TURN, WEIGHT_BPS_SCALE,
    angle_delta_mdeg, normalize_angle_mdeg, select_highest_priority_request,
};
pub use mixer::{
    AnimationLayer, AnimationPlayer, BoneMask, ClipPlayback, FiredAnimationEvent, LayerBlendMode,
    PlaybackMode, PoseEvalScratch, blend_poses_additive, blend_poses_additive_into,
    blend_poses_masked, blend_poses_masked_into,
};
pub use motion_matching::{
    FeatureWeights, MIN_FEATURE_STD_DEV, MOTION_FEATURE_DIM, MOTION_MATCHING_HASH_DOMAIN,
    MOTION_TRAJECTORY_HORIZONS_SEC, MotionDatabaseConfig, MotionFeatureVector, MotionFrameKey,
    MotionFrameSample, MotionMatchError, MotionMatchResult, MotionMatcher, MotionMatchingDatabase,
    MotionQuery,
};
pub use motion_warp_target_aligner::{
    DEFAULT_FALLBACK_BASE_STEP_MM, MAX_FALLBACK_STEP_DISPLACEMENT_MM, MOTION_WARP_BPS_SCALE,
    MOTION_WARP_FULL_TURN_MDEG, MOTION_WARP_HALF_TURN_MDEG, MOTION_WARP_HASH_DOMAIN,
    MotionWarpSnapshot, MotionWarpTargetAligner, WarpActorState, WarpStepInput, WarpStepOutput,
    WarpTargetAnchor, WarpWindowSpec, normalize_yaw_mdeg, shortest_yaw_delta_mdeg,
};
pub use plugin::{
    AnimatedSkeleton, AnimationPlugin, EntityAnimationEvent, animation_fixed_step_system,
    animation_runtime_state_hash, animation_update_interpolate_system,
    capture_animation_pie_snapshot, reset_animation_pie_state,
    reset_animation_pie_state_with_events, restore_animation_pie_snapshot,
};
pub use pose::{BoneSocket, BoneSocketSet, SkeletonPose, normal_matrix_from_mat4};
pub use pose_lod_update_budgeter::{
    AnimActorId, POSE_LOD_BPS_SCALE, POSE_LOD_UPDATE_BUDGETER_HASH_DOMAIN, PoseLodActorInput,
    PoseLodBudgetConfig, PoseLodBudgetSnapshot, PoseLodTickDecision, PoseLodTier,
    PoseLodUpdateBudgeter,
};
pub use procedural_recoil_spring_solver::{
    MAX_RECOIL_SUBSTEP_MS, PROCEDURAL_RECOIL_HASH_DOMAIN, ProceduralRecoilSpringSolver,
    RECOIL_PERMILLE_SCALE, RecoilError, RecoilImpulse, RecoilPoseOffset, RecoilRigId,
    RecoilSpringProfile,
};
pub use ragdoll_blend_recovery_governor::{
    GetUpPose, RAGDOLL_BLEND_RECOVERY_HASH_DOMAIN, RAGDOLL_WEIGHT_BPS_SCALE,
    RagdollBlendRecoveryGovernor, RagdollGovernorError, RagdollPhase, RagdollRecoveryConfig,
    RagdollStepOutput,
};
pub use root_motion::{
    RootMotionConfig, RootMotionDelta, RootMotionKccHandoff, extract_clip_root_motion,
    extract_yaw_radians, strip_root_motion_from_pose, wrap_angle_radians,
};
pub use root_motion_timeline::{
    DEFAULT_TIMELINE_HISTORY_TICKS, MAX_TIMELINE_HISTORY_TICKS, RollbackReport,
    RootMotionAccumulator, RootMotionBlendMode, RootMotionExtractionPolicy, RootMotionRotationMode,
    RootMotionTimelineConfig, RootMotionTimelineError, RootMotionTimelineSnapshot,
    RootMotionTimelineSolver, RootMotionTransformDelta, TimelineCheckpoint, TimelineEventRecord,
    TimelineStepInput, TimelineStepOutput, WeightedRootMotionContribution,
    blend_weighted_root_motion, canonicalize_unit_quat, extract_clip_root_motion_with_policy,
    extract_pose_pair_root_motion, unwrap_yaw_sequence,
};
pub use skeleton::{
    BoundsMode, Joint, JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc,
};
pub use snapshot::{
    AnimationTimeMachineParticipant, MAGIC_ANIM_GRAPH, animation_world_state_hash_blake3,
    capture_animation_world_snapshot_blob, restore_animation_world_snapshot_blob,
};
pub use spring_bone::{
    MIN_SEGMENT_LENGTH, SPRING_BONE_HASH_DOMAIN, SPRING_BONE_SNAPSHOT_VERSION,
    SpringBoneChainConfig, SpringBoneDynamics, SpringBoneError, SpringBoneNodeConfig,
    SpringBoneNodeState, SpringBoneSnapshot, SpringBoneSolver, SpringBoneSolverConfig,
    SpringBoneStepReport, SpringCapsuleCollider, SpringChainAnchor, SpringCollider,
    SpringSphereCollider,
};
pub use state_machine::{
    AnimParamValue, AnimStateId, AnimStateMachine, AnimStateNode, AnimTransitionRule, CompareOp,
    CrossFadeTransition, TransitionCondition,
};
pub use sync_group::{
    SyncGroup, SyncGroupConfig, SyncGroupSnapshot, SyncGroupStepOutput, SyncMarker, SyncMarkerKind,
    SyncMarkerSegment, SyncMemberConfig, SyncMemberEvaluation, SyncMemberId, SyncMemberState,
    SyncMode, SyncTrack, circular_weighted_mean_phase, lerp_phase_wrapped, shortest_phase_delta,
    wrap_unit_phase,
};
pub use turn_in_place_yaw_trigger::{
    CharacterRigId, FULL_TURN_MDEG, HALF_TURN_MDEG, TURN_IN_PLACE_HASH_DOMAIN, TurnAction,
    TurnInPlaceConfig, TurnInPlaceError, TurnInPlaceStepOutput, TurnInPlaceYawTrigger,
};
pub use tween::{
    Ease, MaterialTweenParams, Tween, TweenLoopMode, TweenPlayer, TweenTarget, TweenValue,
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AnimationSubsystem;

#[cfg(test)]
mod tests {
    use super::AnimationSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = AnimationSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}
