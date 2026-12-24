//! `unbound-engine-animation`：L1 glTF 1.4.1 纯 Rust CPU 骨骼采样、分层混合、`BoneSocket` 与强类型 Tween 子系统。

pub mod clip;
pub mod error;
pub mod gltf_loader;
pub mod mixer;
pub mod plugin;
pub mod pose;
pub mod skeleton;
pub mod tween;

pub use clip::{
    AnimationClip, AnimationEventMarker, CubicQuatKeyframe, CubicVec3Keyframe, Interpolation,
    JointChannel, QuatTrack, Vec3Track,
};
pub use error::AnimationError;
pub use gltf_loader::{GltfAnimationAsset, load_gltf_bytes, load_gltf_with_buffers};
pub use mixer::{
    AnimationLayer, AnimationPlayer, BoneMask, ClipPlayback, FiredAnimationEvent, PlaybackMode,
};
pub use plugin::{
    AnimatedSkeleton, AnimationPlugin, EntityAnimationEvent, animation_fixed_step_system,
    animation_update_interpolate_system,
};
pub use pose::{BoneSocket, BoneSocketSet, SkeletonPose, normal_matrix_from_mat4};
pub use skeleton::{
    BoundsMode, Joint, JointTransform, Skeleton, normalize_quat_safe, slerp_shortest_arc,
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
