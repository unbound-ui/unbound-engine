//! `unbound-engine-animation`：L1 glTF 1.4.1 纯 Rust CPU 骨骼采样、分层混合、Root Motion、`BoneSocket`、强类型 Tween 与 `unbound-3d` GPU 蒙皮桥接子系统。

pub mod blend_tree;
pub mod clip;
pub mod curve;
pub mod error;
pub mod event_track;
pub mod gltf_loader;
#[cfg(feature = "gpu-skinning")]
pub mod gpu_bridge;
pub mod ik;
pub mod mixer;
pub mod plugin;
pub mod pose;
pub mod root_motion;
pub mod skeleton;
pub mod state_machine;
pub mod tween;

pub use blend_tree::{
    BlendSample1D, BlendSample2D, BlendSampleWeight, BlendSpace1D, BlendTree1D, BlendTree2D,
    blend_clips_weighted,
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
pub use event_track::{AnimationEvent, AnimationEventTrack, EventTriggerCursor};
pub use gltf_loader::{GltfAnimationAsset, load_gltf_bytes, load_gltf_with_buffers};
#[cfg(feature = "gpu-skinning")]
pub use gpu_bridge::{
    MAT3X4_BYTE_SIZE, Mat3x4, RecordingSkinningSink, SkinAabb, SkinBoundsConfig,
    SkinPaletteAllocation, SkinVertex, SkinnedEntitySubmission, SkinningBatch, SkinningPaletteSink,
    Unbound3dBoundsMode, matrices_as_ssbo_bytes, pack_pose_mat3x4, pack_pose_mat3x4_into,
    pose_joint_world_aabb, resolve_unbound3d_bounds_mode, resolve_world_culling_bounds,
    skin_vertex_mat3x4,
};
pub use ik::{TwoBoneIkInput, TwoBoneIkSolution, solve_two_bone_ik};
pub use mixer::{
    AnimationLayer, AnimationPlayer, BoneMask, ClipPlayback, FiredAnimationEvent, LayerBlendMode,
    PlaybackMode, blend_poses_additive, blend_poses_masked,
};
pub use plugin::{
    AnimatedSkeleton, AnimationPlugin, EntityAnimationEvent, animation_fixed_step_system,
    animation_runtime_state_hash, animation_update_interpolate_system, reset_animation_pie_state,
};
pub use pose::{BoneSocket, BoneSocketSet, SkeletonPose, normal_matrix_from_mat4};
pub use root_motion::{
    RootMotionConfig, RootMotionDelta, RootMotionKccHandoff, extract_clip_root_motion,
    extract_yaw_radians, strip_root_motion_from_pose, wrap_angle_radians,
};
pub use skeleton::{
    BoundsMode, Joint, JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc,
};
pub use state_machine::{
    AnimParamValue, AnimStateId, AnimStateMachine, AnimStateNode, AnimTransitionRule,
    AnimationState, AnimationStateMachine, CompareOp, CrossFadeTransition, StateMotion,
    StateTransition, StateTransitionRecord, TransitionCondition,
};
pub use tween::{
    Ease, MaterialTweenParams, Tween, TweenLoopMode, TweenPlayer, TweenTarget, TweenValue,
};

/// L1 动画子系统标记类型（保留门面兼容）。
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
