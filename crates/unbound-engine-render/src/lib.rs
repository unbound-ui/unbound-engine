//! 渲染层核心抽象、相机跟随震屏、程序化 PBR 批次合并与宿主桥接配置。

use unbound_3d_core::{
    CameraProjection, CameraState, LightingConfig, MeshData, PbrMaterial, PbrVertex,
    RenderQualityTier, Submesh,
};
use unbound_3d_host::Viewport3DHostController;
use unbound_engine_core::{
    CameraTarget, RenderEntityKind, RenderEntitySnapshot, RenderSceneSnapshot, Vec3,
};
use unbound_gpu::ViewportId;

/// 基于只读 [`RenderSceneSnapshot`] 的统一渲染器抽象。
pub trait SceneRenderer {
    /// 准备本帧相机与场景状态。
    fn prepare_frame(&mut self, scene: &RenderSceneSnapshot, delta_seconds: f32);

    /// 将当前准备好的场景构建为单个 `unbound-3d-core` 合并网格。
    fn build_mesh_data(&self, scene: &RenderSceneSnapshot) -> MeshData;

    /// 返回当前帧生效的相机状态快照。
    fn camera_state(&self) -> CameraState;

    /// 返回当前帧生效的光照与曝光配置。
    fn lighting_config(&self) -> LightingConfig;
}

/// 平滑第三人称斜俯视跟随相机与震屏衰减控制器。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FollowCameraRig {
    focus: Vec3,
    offset: Vec3,
    smoothing_speed: f32,
    shake_intensity: f32,
    shake_decay: f32,
    shake_phase: f32,
    fov_y_rad: f32,
    near: f32,
    far: f32,
}

impl Default for FollowCameraRig {
    fn default() -> Self {
        Self {
            focus: Vec3::ZERO,
            offset: Vec3::new(0.0, 18.0, 14.0),
            smoothing_speed: 10.0,
            shake_intensity: 0.0,
            shake_decay: 4.5,
            shake_phase: 0.0,
            fov_y_rad: std::f32::consts::FRAC_PI_4,
            near: 0.1,
            far: 200.0,
        }
    }
}

impl FollowCameraRig {
    /// 立即对齐至给定目标，跳过插值延迟。
    pub fn snap_to(&mut self, target: CameraTarget) {
        self.focus = target.focus;
        self.offset = target.offset;
        self.shake_intensity = target.shake_intensity.max(0.0);
    }

    /// 触发一次额外震屏脉冲（与当前强度取最大值防止叠加溢出）。
    pub fn add_shake(&mut self, intensity: f32) {
        if intensity.is_finite() && intensity > 0.0 {
            self.shake_intensity = self.shake_intensity.max(intensity).min(3.0);
        }
    }

    /// 返回当前剩余震屏强度。
    #[must_use]
    pub const fn shake_intensity(&self) -> f32 {
        self.shake_intensity
    }

    /// 按帧耗时平滑追随目标并衰减震屏。
    pub fn update(&mut self, target: CameraTarget, delta_seconds: f32) {
        let dt = if delta_seconds.is_finite() && delta_seconds > 0.0 {
            delta_seconds.min(0.25)
        } else {
            0.0
        };
        let blend = (1.0 - (-self.smoothing_speed * dt).exp()).clamp(0.0, 1.0);
        self.focus = self.focus.lerp(target.focus, blend);
        self.offset = self.offset.lerp(target.offset, blend);

        let incoming_shake = if target.shake_intensity.is_finite() {
            target.shake_intensity.max(0.0)
        } else {
            0.0
        };
        self.shake_intensity = self.shake_intensity.max(incoming_shake);
        if self.shake_intensity > 1e-4 {
            self.shake_phase += dt * 42.0;
            self.shake_intensity = (self.shake_intensity - self.shake_decay * dt).max(0.0);
        } else {
            self.shake_intensity = 0.0;
        }
    }

    /// 输出供 `unbound-3d-core` / `unbound-3d-host` 消费的 [`CameraState`]。
    #[must_use]
    pub fn camera_state(&self) -> CameraState {
        let shake_x = self.shake_phase.sin() * self.shake_intensity;
        let shake_z = (self.shake_phase * 1.37).cos() * self.shake_intensity;
        let shake_offset = Vec3::new(shake_x, 0.0, shake_z);
        let focus = self.focus + shake_offset;
        let position = focus + self.offset;

        CameraState {
            position: position.to_array(),
            target: focus.to_array(),
            up: [0.0, 1.0, 0.0],
            near: self.near,
            far: self.far,
            projection: CameraProjection::Perspective {
                fov_y_rad: self.fov_y_rad,
            },
        }
    }
}

/// 接入 `unbound-3d-host` 离屏视口的桥接配置骨架。
#[derive(Debug, Clone, PartialEq)]
pub struct ViewportBridgeConfig {
    /// 与 `unbound-ui` 视口节点绑定的唯一 ID。
    pub viewport_id: u64,
    /// DevTools 显存统计标签。
    pub debug_label: String,
    /// 默认渲染画质档位。
    pub quality_tier: RenderQualityTier,
    /// 是否启用主光单向阴影贴图。
    pub shadows_enabled: bool,
    /// HDR 离屏背景清屏颜色（线性 RGBA）。
    pub clear_color: [f32; 4],
}

impl Default for ViewportBridgeConfig {
    fn default() -> Self {
        Self {
            viewport_id: 1,
            debug_label: String::from("unbound-engine-survivor-viewport"),
            quality_tier: RenderQualityTier::Studio,
            shadows_enabled: true,
            clear_color: [0.03, 0.04, 0.06, 1.0],
        }
    }
}

impl ViewportBridgeConfig {
    /// 根据配置创建线程安全的 [`Viewport3DHostController`]。
    #[must_use]
    pub fn build_host_controller(&self) -> Viewport3DHostController {
        let controller = Viewport3DHostController::new(ViewportId::new(self.viewport_id))
            .with_debug_label(self.debug_label.clone());
        controller.set_quality_tier(self.quality_tier);
        controller.set_shadows_enabled(self.shadows_enabled);
        controller.set_clear_color(self.clear_color);
        controller
    }
}

/// CPU 端程序化场景批次合并器。
///
/// 因上游 `unbound-3d-render` 为单 `MeshData` + 多 `Submesh` 架构，
/// 此组件将竞技场、实体、投射物、粒子与地面预警圈统一打包为单个 [`MeshData`]。
#[derive(Debug, Default)]
pub struct ProceduralSceneBatcher {
    camera_rig: FollowCameraRig,
    lighting: LightingConfig,
}

impl ProceduralSceneBatcher {
    /// 创建带默认灯光与斜俯视相机的批次合并器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            camera_rig: FollowCameraRig::default(),
            lighting: LightingConfig::default(),
        }
    }

    /// 获取可变相机控制器引用（例如外部触发震屏脉冲）。
    pub fn camera_rig_mut(&mut self) -> &mut FollowCameraRig {
        &mut self.camera_rig
    }

    /// 覆盖场景光照配置。
    pub fn set_lighting(&mut self, lighting: LightingConfig) {
        self.lighting = lighting;
    }

    /// 将完整场景快照批量同步至 [`Viewport3DHostController`]。
    pub fn sync_to_host(&self, host: &Viewport3DHostController, scene: &RenderSceneSnapshot) {
        host.set_camera(Some(self.camera_state()));
        host.set_lighting(self.lighting_config());
        host.set_mesh(self.build_mesh_data(scene));
    }

    fn append_box(
        vertices: &mut Vec<PbrVertex>,
        indices: &mut Vec<u32>,
        center: [f32; 3],
        half_extents: [f32; 3],
        color: [f32; 3],
    ) {
        let base = vertices.len() as u32;
        let [cx, cy, cz] = center;
        let [hx, hy, hz] = half_extents;

        // 顶面（+Y 法线）与四个侧面采用简洁 24 顶点硬法线立方体，确保光照边界锐利。
        let faces: [([f32; 3], [[f32; 3]; 4]); 6] = [
            (
                [0.0, 1.0, 0.0],
                [
                    [cx - hx, cy + hy, cz - hz],
                    [cx - hx, cy + hy, cz + hz],
                    [cx + hx, cy + hy, cz + hz],
                    [cx + hx, cy + hy, cz - hz],
                ],
            ),
            (
                [0.0, -1.0, 0.0],
                [
                    [cx - hx, cy - hy, cz + hz],
                    [cx - hx, cy - hy, cz - hz],
                    [cx + hx, cy - hy, cz - hz],
                    [cx + hx, cy - hy, cz + hz],
                ],
            ),
            (
                [0.0, 0.0, 1.0],
                [
                    [cx - hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy + hy, cz + hz],
                    [cx - hx, cy + hy, cz + hz],
                ],
            ),
            (
                [0.0, 0.0, -1.0],
                [
                    [cx + hx, cy - hy, cz - hz],
                    [cx - hx, cy - hy, cz - hz],
                    [cx - hx, cy + hy, cz - hz],
                    [cx + hx, cy + hy, cz - hz],
                ],
            ),
            (
                [1.0, 0.0, 0.0],
                [
                    [cx + hx, cy - hy, cz + hz],
                    [cx + hx, cy - hy, cz - hz],
                    [cx + hx, cy + hy, cz - hz],
                    [cx + hx, cy + hy, cz + hz],
                ],
            ),
            (
                [-1.0, 0.0, 0.0],
                [
                    [cx - hx, cy - hy, cz - hz],
                    [cx - hx, cy - hy, cz + hz],
                    [cx - hx, cy + hy, cz + hz],
                    [cx - hx, cy + hy, cz - hz],
                ],
            ),
        ];

        for (face_idx, (normal, corners)) in faces.iter().enumerate() {
            let v_offset = base + (face_idx as u32) * 4;
            let uvs = [[0.0, 0.0], [1.0, 0.0], [1.0, 1.0], [0.0, 1.0]];
            for (corner_idx, pos) in corners.iter().enumerate() {
                vertices.push(
                    PbrVertex::new(*pos, *normal)
                        .with_uv0(uvs[corner_idx])
                        .with_color(color),
                );
            }
            indices.extend_from_slice(&[
                v_offset,
                v_offset + 1,
                v_offset + 2,
                v_offset,
                v_offset + 2,
                v_offset + 3,
            ]);
        }
    }

    fn append_ground_quad(
        vertices: &mut Vec<PbrVertex>,
        indices: &mut Vec<u32>,
        center: [f32; 3],
        half_x: f32,
        half_z: f32,
        color: [f32; 3],
    ) {
        let base = vertices.len() as u32;
        let [cx, cy, cz] = center;
        let normal = [0.0, 1.0, 0.0];
        let corners = [
            ([cx - half_x, cy, cz - half_z], [0.0, 0.0]),
            ([cx - half_x, cy, cz + half_z], [0.0, 1.0]),
            ([cx + half_x, cy, cz + half_z], [1.0, 1.0]),
            ([cx + half_x, cy, cz - half_z], [1.0, 0.0]),
        ];
        for (pos, uv) in corners {
            vertices.push(PbrVertex::new(pos, normal).with_uv0(uv).with_color(color));
        }
        indices.extend_from_slice(&[base, base + 1, base + 2, base, base + 2, base + 3]);
    }

    fn entity_color(entity: &RenderEntitySnapshot) -> [f32; 3] {
        let flash = entity.hit_flash.clamp(0.0, 1.0);
        [
            entity.tint[0] + (1.0 - entity.tint[0]) * flash,
            entity.tint[1] + (1.0 - entity.tint[1]) * flash,
            entity.tint[2] + (1.0 - entity.tint[2]) * flash,
        ]
    }
}

impl SceneRenderer for ProceduralSceneBatcher {
    fn prepare_frame(&mut self, scene: &RenderSceneSnapshot, delta_seconds: f32) {
        self.camera_rig.update(scene.camera_target, delta_seconds);
    }

    fn build_mesh_data(&self, scene: &RenderSceneSnapshot) -> MeshData {
        let mut vertices = Vec::new();
        let mut indices = Vec::new();
        let mut submeshes = Vec::new();

        // 材质 0：竞技场地面；材质 1：不透明实体；材质 2：自发光投射物/粒子/预警圈。
        let materials = vec![
            PbrMaterial::default()
                .with_base_color([0.14, 0.16, 0.20, 1.0])
                .with_roughness(0.88)
                .with_metallic(0.05),
            PbrMaterial::default()
                .with_base_color([1.0, 1.0, 1.0, 1.0])
                .with_roughness(0.45)
                .with_metallic(0.15),
            PbrMaterial::default()
                .with_base_color([1.0, 1.0, 1.0, 1.0])
                .with_roughness(0.25)
                .with_emissive([1.0, 1.0, 1.0], 2.0),
        ];

        // 1. 竞技场地面切片。
        let half_arena = scene.arena_half_extent.max(8.0);
        let floor_offset = indices.len() as u32;
        Self::append_ground_quad(
            &mut vertices,
            &mut indices,
            [0.0, 0.0, 0.0],
            half_arena,
            half_arena,
            [1.0, 1.0, 1.0],
        );
        submeshes.push(Submesh::new(
            floor_offset,
            (indices.len() as u32) - floor_offset,
            0,
        ));

        // 2. 不透明实体切片。
        let entities_offset = indices.len() as u32;
        for entity in &scene.entities {
            let r = entity.radius.max(0.1);
            let h = match entity.kind {
                RenderEntityKind::Player => r * 1.6,
                RenderEntityKind::Enemy(_) => r * 1.2,
                RenderEntityKind::XpGem | RenderEntityKind::PickupHeal => r * 0.65,
                RenderEntityKind::Prop => r * 2.2,
            };
            let color = Self::entity_color(entity);
            Self::append_box(
                &mut vertices,
                &mut indices,
                [entity.position.x, entity.position.y + h, entity.position.z],
                [r, h, r],
                color,
            );
        }
        let entities_count = (indices.len() as u32) - entities_offset;
        if entities_count > 0 {
            submeshes.push(Submesh::new(entities_offset, entities_count, 1));
        }

        // 3. 自发光投射物、粒子与预警圈切片。
        let fx_offset = indices.len() as u32;
        for proj in &scene.projectiles {
            let r = proj.radius.max(0.08);
            Self::append_box(
                &mut vertices,
                &mut indices,
                proj.position.to_array(),
                [r, r, r],
                proj.color,
            );
        }
        for particle in &scene.particles {
            let s = (particle.size * particle.life_ratio.clamp(0.0, 1.0)).max(0.04);
            Self::append_box(
                &mut vertices,
                &mut indices,
                particle.position.to_array(),
                [s, s, s],
                particle.color,
            );
        }
        for ring in &scene.telegraphs {
            let r = ring.radius.max(0.2);
            Self::append_ground_quad(
                &mut vertices,
                &mut indices,
                [ring.center.x, 0.02, ring.center.z],
                r,
                r,
                ring.color,
            );
        }
        let fx_count = (indices.len() as u32) - fx_offset;
        if fx_count > 0 {
            submeshes.push(Submesh::new(fx_offset, fx_count, 2));
        }

        MeshData::new(vertices, indices, submeshes, materials)
    }

    fn camera_state(&self) -> CameraState {
        self.camera_rig.camera_state()
    }

    fn lighting_config(&self) -> LightingConfig {
        self.lighting
    }
}

#[cfg(test)]
mod tests {
    use super::{FollowCameraRig, ProceduralSceneBatcher, SceneRenderer, ViewportBridgeConfig};
    use unbound_engine_core::{
        CameraTarget, EnemyKind, ParticleSnapshot, ProjectileSnapshot, RenderEntityKind,
        RenderEntitySnapshot, RenderSceneSnapshot, TelegraphRingSnapshot, Vec3, WeaponKind,
    };

    #[test]
    fn follow_camera_rig_smooths_position_and_decays_shake() {
        let mut rig = FollowCameraRig::default();
        let target = CameraTarget {
            focus: Vec3::new(10.0, 0.0, -5.0),
            offset: Vec3::new(0.0, 18.0, 14.0),
            shake_intensity: 0.8,
        };
        rig.update(target, 0.1);
        let cam = rig.camera_state();
        assert!(cam.target[0] > 0.0);
        assert!(rig.shake_intensity() < 0.8);
    }

    #[test]
    fn procedural_batcher_builds_valid_mesh_and_submeshes() {
        let scene = RenderSceneSnapshot {
            arena_half_extent: 20.0,
            entities: vec![
                RenderEntitySnapshot {
                    id: 1,
                    kind: RenderEntityKind::Player,
                    position: Vec3::ZERO,
                    yaw_rad: 0.0,
                    radius: 0.5,
                    hit_flash: 1.0,
                    tint: [0.2, 0.4, 0.8],
                },
                RenderEntitySnapshot {
                    id: 2,
                    kind: RenderEntityKind::Enemy(EnemyKind::Swarmer),
                    position: Vec3::new(3.0, 0.0, 2.0),
                    yaw_rad: 0.5,
                    radius: 0.4,
                    hit_flash: 0.0,
                    tint: [0.9, 0.2, 0.2],
                },
            ],
            projectiles: vec![ProjectileSnapshot {
                weapon: WeaponKind::ArcBolt,
                position: Vec3::new(1.0, 1.0, 0.0),
                direction: Vec3::new(1.0, 0.0, 0.0),
                radius: 0.15,
                color: [0.2, 0.9, 1.0],
            }],
            particles: vec![ParticleSnapshot {
                position: Vec3::new(2.0, 0.5, 0.0),
                size: 0.2,
                life_ratio: 0.5,
                color: [1.0, 0.8, 0.3],
            }],
            telegraphs: vec![TelegraphRingSnapshot {
                center: Vec3::new(3.0, 0.0, 2.0),
                radius: 1.5,
                progress: 0.7,
                color: [1.0, 0.1, 0.1],
            }],
            ..RenderSceneSnapshot::default()
        };

        let mut batcher = ProceduralSceneBatcher::new();
        batcher.prepare_frame(&scene, 1.0 / 60.0);
        let mesh = batcher.build_mesh_data(&scene);

        assert_eq!(mesh.submeshes.len(), 3);
        assert_eq!(mesh.materials.len(), 3);
        assert!(!mesh.vertices.is_empty());
        assert!(
            mesh.indices
                .iter()
                .all(|&idx| (idx as usize) < mesh.vertices.len())
        );

        let cfg = ViewportBridgeConfig::default();
        assert_eq!(cfg.viewport_id, 1);
    }
}
