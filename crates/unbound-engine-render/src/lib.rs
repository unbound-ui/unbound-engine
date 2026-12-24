//! 渲染层核心抽象、相机跟随震屏、通用程序化 PBR 几何原语、色彩工具与宿主视口桥接。

pub mod bridge;
pub mod camera;
pub mod geometry;
pub mod materials;

use unbound_3d_core::{CameraState, LightingConfig, MeshData};

pub use bridge::{ViewportBridge, ViewportBridgeConfig};
pub use camera::{FollowCameraConfig, FollowCameraRig, ShakePreset};
pub use materials::{linear_channel_to_srgb, linear_to_srgb, sanitize_linear_color};

/// 面向任意场景快照类型 `S` 的统一渲染器抽象。
pub trait SceneRenderer<S> {
    /// 准备本帧相机与场景状态。
    fn prepare_frame(&mut self, scene: &S, delta_seconds: f32);

    /// 将当前准备好的场景构建为单个 `unbound-3d-core` 合并网格。
    fn build_mesh_data(&self, scene: &S) -> MeshData;

    /// 返回当前帧生效的相机状态快照。
    fn camera_state(&self) -> CameraState;

    /// 返回当前帧生效的光照与曝光配置。
    fn lighting_config(&self) -> LightingConfig;
}

#[cfg(test)]
mod tests {
    use super::{
        FollowCameraConfig, FollowCameraRig, ShakePreset, ViewportBridge, ViewportBridgeConfig,
        geometry, linear_channel_to_srgb, linear_to_srgb, sanitize_linear_color,
    };
    use unbound_3d_core::{CameraState, LightingConfig, MeshData, PbrMaterial, Submesh};
    use unbound_engine_core::{CameraTarget, Vec3};

    #[test]
    fn follow_camera_rig_smooths_decays_presets_and_guards_invalid_inputs() {
        let mut rig = FollowCameraRig::with_config(FollowCameraConfig::default());
        let target = CameraTarget {
            focus: Vec3::new(10.0, 0.0, -5.0),
            offset: Vec3::new(0.0, 18.0, 14.0),
            shake_intensity: 0.0,
        };

        rig.trigger_shake_preset(ShakePreset::HeavyHit);
        let initial_shake = rig.shake_intensity();
        assert!((initial_shake - ShakePreset::HeavyHit.intensity()).abs() < 1e-5);

        let mut prev_shake = initial_shake;
        for _ in 0..8 {
            rig.update(target, 0.05);
            let cur = rig.shake_intensity();
            assert!(cur <= prev_shake);
            prev_shake = cur;
        }
        assert!(rig.focus().x > 0.0);
        assert!(rig.focus().z < 0.0);

        let bad_target = CameraTarget {
            focus: Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
            offset: Vec3::new(f32::NAN, 18.0, 14.0),
            shake_intensity: f32::NAN,
        };
        rig.update(bad_target, -0.5);
        rig.add_shake(f32::INFINITY);
        let cam = rig.camera_state();
        assert!(cam.position.iter().all(|v| v.is_finite()));
        assert!(cam.target.iter().all(|v| v.is_finite()));
    }

    #[test]
    fn color_helpers_convert_srgb_and_sanitize_non_finite_values() {
        assert_eq!(linear_channel_to_srgb(0.0), 0.0);
        assert!((linear_channel_to_srgb(1.0) - 1.0).abs() < 1e-5);
        assert!(linear_to_srgb([0.2, 0.2, 0.2])[0] > 0.4);
        assert_eq!(
            sanitize_linear_color([f32::NAN, -0.5, 2.5]),
            [0.0, 0.0, 1.0]
        );
    }

    #[test]
    fn geometry_primitives_produce_valid_normals_and_indices() {
        let mut vertices = Vec::new();
        let mut indices = Vec::new();
        geometry::append_oriented_box(
            &mut vertices,
            &mut indices,
            [0.0, 0.5, 0.0],
            [0.5, 0.5, 0.5],
            0.3,
            [0.8, 0.8, 0.8],
        );
        geometry::append_cylinder(
            &mut vertices,
            &mut indices,
            [2.0, 0.0, 0.0],
            0.4,
            1.2,
            8,
            [0.6, 0.7, 0.9],
        );
        geometry::append_ring(
            &mut vertices,
            &mut indices,
            [0.0, 0.05, 0.0],
            0.8,
            1.0,
            16,
            [1.0, 0.2, 0.2],
        );
        assert!(!vertices.is_empty());
        assert!(!indices.is_empty());
        assert!(indices.iter().all(|&i| (i as usize) < vertices.len()));
        for v in &vertices {
            assert!(v.position.iter().all(|c| c.is_finite()));
            let n_len =
                (v.normal[0] * v.normal[0] + v.normal[1] * v.normal[1] + v.normal[2] * v.normal[2])
                    .sqrt();
            assert!((n_len - 1.0).abs() < 1e-3, "normal length = {n_len}");
        }
    }

    #[test]
    fn viewport_bridge_builds_controller_and_syncs_frame() {
        let cfg = ViewportBridgeConfig::default();
        assert_eq!(cfg.viewport_id, 1);

        let bridge = ViewportBridge::new(cfg.clone());
        assert_eq!(bridge.config().viewport_id, cfg.viewport_id);

        let mut vertices = Vec::new();
        let mut indices = Vec::new();
        geometry::append_ground_quad(
            &mut vertices,
            &mut indices,
            [0.0, 0.0, 0.0],
            4.0,
            4.0,
            [0.2, 0.2, 0.25],
        );
        let index_count = indices.len() as u32;
        let mesh = MeshData::new(
            vertices,
            indices,
            vec![Submesh::new(0, index_count, 0)],
            vec![PbrMaterial::default()],
        );
        bridge.sync_frame(mesh, CameraState::default(), LightingConfig::default());
        let _pass = bridge.build_pass();
    }
}
