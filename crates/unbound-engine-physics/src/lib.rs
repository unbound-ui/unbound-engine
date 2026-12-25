//! `unbound-engine-physics`：基于 `rapier3d 0.36.x` 的单轨 3D 确定性物理子系统。
//!
//! 职责边界：
//! - 精确 3D 刚体、碰撞体、触发器（Sensor）、射线/形状/球体扫掠查询与 3D 运动学角色控制器（KCC）归本 crate；
//! - 大规模轻量群体分离与空间网格索引归 `unbound-engine-core::spatial`；
//! - 本 crate 严禁引入任何游戏玩法耦合、窗口/GPU 依赖或与其他 L1 子系统的横向依赖。

pub mod determinism;
pub mod kcc;
pub mod plugin;
pub mod types;
pub mod world;

pub use determinism::{
    DeterminismGuardError, det_acos, det_atan2, det_cos, det_extract_twist_angle,
    det_quat_from_axis_angle, det_sin, det_sqrt, is_enhanced_determinism_enabled,
    verify_feature_combination,
};
pub use kcc::{
    AutostepConfig, CharacterLength, KccCollision, KccConfig, KccInput, KccMoveResult, KccState,
};
pub use plugin::{PhysicsPlugin, physics_fixed_step};
pub use types::{
    ActiveContact, ActiveSensorOverlap, BatchRaycastQuery, BatchRaycastResult, BatchShapecastQuery,
    BatchSphereSweepQuery, BatchSweepResult, Collider, ColliderShape, CollisionEvent,
    CollisionEventKind, CollisionGroups, ExternalForce, OverlapHit, PhysicsConfig, PhysicsError,
    QueryFilterConfig, RaycastHit, RigidBody, RigidBodyType, SensorEvent, ShapecastHit,
    SphereCastHit, SphereCastQuery, SurfaceProbeHit, SweepHit,
};
pub use world::{PhysicsWorld, StepEvents};

/// 物理子系统门面占位类型（向后兼容 M0 骨架导出）。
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
        assert!(is_enhanced_determinism_enabled());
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

        // 土狼时间：离地第 6 Tick 按跳可起跳，第 7 Tick 不可起跳。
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

        // 跳跃缓冲：落地前第 8 Tick 按跳触地即跳，第 9 Tick 过期不跳。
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
