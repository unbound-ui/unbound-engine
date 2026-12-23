//! 渲染层核心抽象、相机跟随震屏、程序化 PBR 批次合并与宿主桥接配置。

pub mod batcher;
pub mod bridge;
pub mod camera;
pub mod geometry;
pub mod materials;

use unbound_3d_core::{CameraState, LightingConfig, MeshData};
use unbound_engine_core::RenderSceneSnapshot;

pub use batcher::{
    BatchScratchBuffers, BatchStats, ProceduralSceneBatcher, core_yaw_to_render_yaw,
};
pub use bridge::{ViewportBridge, ViewportBridgeConfig};
pub use camera::{FollowCameraConfig, FollowCameraRig, ShakePreset};
pub use materials::{
    HIT_FLASH_MATERIAL_THRESHOLD, MaterialPalette, MaterialSlot, apply_hit_flash_tint,
    is_enemy_projectile, linear_channel_to_srgb, linear_to_srgb, sanitize_linear_color,
    survivor_lighting_config,
};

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

#[cfg(test)]
mod tests {
    use super::{
        FollowCameraConfig, FollowCameraRig, HIT_FLASH_MATERIAL_THRESHOLD, MaterialPalette,
        MaterialSlot, ProceduralSceneBatcher, SceneRenderer, ShakePreset, ViewportBridge,
        ViewportBridgeConfig, is_enemy_projectile, linear_channel_to_srgb, linear_to_srgb,
    };
    use unbound_3d_core::{AlphaMode, MeshData};
    use unbound_engine_core::{
        CameraTarget, EnemyKind, ParticleSnapshot, ProjectileSnapshot, RenderEntityKind,
        RenderEntitySnapshot, RenderSceneSnapshot, TelegraphRingSnapshot, Vec3, WeaponKind,
    };

    fn assert_valid_mesh(mesh: &MeshData) {
        assert!(!mesh.vertices.is_empty());
        assert!(!mesh.indices.is_empty());
        assert_eq!(mesh.materials.len(), MaterialSlot::COUNT);
        assert!(
            mesh.indices
                .iter()
                .all(|&idx| (idx as usize) < mesh.vertices.len()),
            "index out of vertex bounds"
        );
        for v in &mesh.vertices {
            assert!(
                v.position.iter().all(|c| c.is_finite())
                    && v.normal.iter().all(|c| c.is_finite())
                    && v.tangent.iter().all(|c| c.is_finite())
                    && v.uv0.iter().all(|c| c.is_finite())
                    && v.color.iter().all(|c| c.is_finite()),
                "vertex contains non-finite value"
            );
            let n_len =
                (v.normal[0] * v.normal[0] + v.normal[1] * v.normal[1] + v.normal[2] * v.normal[2])
                    .sqrt();
            assert!((n_len - 1.0).abs() < 1e-3, "normal length = {n_len}");
        }
        for sub in &mesh.submeshes {
            assert!(sub.material_index < mesh.materials.len());
            assert!((sub.index_offset as usize + sub.index_count as usize) <= mesh.indices.len());
        }
    }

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

        // 严格单调衰减验证。
        let mut prev_shake = initial_shake;
        for _ in 0..8 {
            rig.update(target, 0.05);
            let cur = rig.shake_intensity();
            assert!(cur <= prev_shake);
            prev_shake = cur;
        }
        assert!(rig.focus().x > 0.0);
        assert!(rig.focus().z < 0.0);

        // 非法输入防御：NaN / Inf / 负 dt 不得污染状态。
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
    fn materials_srgb_conversion_and_hit_flash_slot_work() {
        let mats = MaterialPalette::build_materials();
        assert_eq!(mats.len(), MaterialSlot::COUNT);
        assert_eq!(
            mats[MaterialSlot::TelegraphRing.index()].alpha_mode,
            AlphaMode::Blend
        );
        assert!(mats[MaterialSlot::TelegraphRing.index()].double_sided);

        // sRGB 转换提升暗部中间调且保持端点不变。
        assert_eq!(linear_channel_to_srgb(0.0), 0.0);
        assert!((linear_channel_to_srgb(1.0) - 1.0).abs() < 1e-5);
        assert!(linear_to_srgb([0.2, 0.2, 0.2])[0] > 0.4);

        // 敌我弹幕区分。
        assert!(is_enemy_projectile([1.0, 0.12, 0.15]));
        assert!(!is_enemy_projectile([0.2, 0.9, 1.0]));

        // 受击闪白阈值切换 HitFlash 材质槽。
        let scene = RenderSceneSnapshot {
            arena_half_extent: 16.0,
            entities: vec![
                RenderEntitySnapshot {
                    id: 1,
                    kind: RenderEntityKind::Enemy(EnemyKind::Swarmer),
                    position: Vec3::new(2.0, 0.0, 0.0),
                    yaw_rad: 0.0,
                    radius: 0.4,
                    hit_flash: HIT_FLASH_MATERIAL_THRESHOLD + 0.1,
                    tint: [0.9, 0.2, 0.2],
                },
                RenderEntitySnapshot {
                    id: 2,
                    kind: RenderEntityKind::Enemy(EnemyKind::Swarmer),
                    position: Vec3::new(-2.0, 0.0, 0.0),
                    yaw_rad: 0.0,
                    radius: 0.4,
                    hit_flash: 0.05,
                    tint: [0.9, 0.2, 0.2],
                },
            ],
            ..RenderSceneSnapshot::default()
        };
        let mut batcher = ProceduralSceneBatcher::new();
        let mut mesh = MeshData::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MaterialPalette::build_materials(),
        );
        let stats = batcher.build_mesh_into(&scene, &mut mesh);
        assert_eq!(stats.hit_flash_entities, 1);
        assert!(
            mesh.submeshes
                .iter()
                .any(|s| s.material_index == MaterialSlot::HitFlash.index())
        );
    }

    #[test]
    fn arena_entities_weapons_pickups_particles_and_telegraphs_build_cleanly() {
        let scene = RenderSceneSnapshot {
            arena_half_extent: 24.0,
            entities: vec![
                RenderEntitySnapshot {
                    id: 1,
                    kind: RenderEntityKind::Player,
                    position: Vec3::ZERO,
                    yaw_rad: 0.4,
                    radius: 0.5,
                    hit_flash: 0.0,
                    tint: [0.2, 0.55, 0.95],
                },
                RenderEntitySnapshot {
                    id: 2,
                    kind: RenderEntityKind::Enemy(EnemyKind::Swarmer),
                    position: Vec3::new(3.0, 0.0, 2.0),
                    yaw_rad: 0.1,
                    radius: 0.4,
                    hit_flash: 0.0,
                    tint: [0.85, 0.2, 0.2],
                },
                RenderEntitySnapshot {
                    id: 3,
                    kind: RenderEntityKind::Enemy(EnemyKind::Sprinter),
                    position: Vec3::new(5.0, 0.0, -1.0),
                    yaw_rad: 1.2,
                    radius: 0.45,
                    hit_flash: 0.0,
                    tint: [0.95, 0.45, 0.15],
                },
                RenderEntitySnapshot {
                    id: 4,
                    kind: RenderEntityKind::Enemy(EnemyKind::Brute),
                    position: Vec3::new(-4.0, 0.0, 3.0),
                    yaw_rad: 0.8,
                    radius: 1.05,
                    hit_flash: 0.0,
                    tint: [0.55, 0.2, 0.25],
                },
                RenderEntitySnapshot {
                    id: 5,
                    kind: RenderEntityKind::Enemy(EnemyKind::Spitter),
                    position: Vec3::new(-3.0, 0.0, -4.0),
                    yaw_rad: 2.0,
                    radius: 0.55,
                    hit_flash: 0.0,
                    tint: [0.65, 0.2, 0.75],
                },
                RenderEntitySnapshot {
                    id: 6,
                    kind: RenderEntityKind::Enemy(EnemyKind::Boss),
                    position: Vec3::new(0.0, 0.0, -10.0),
                    yaw_rad: 0.0,
                    radius: 1.6,
                    hit_flash: 0.0,
                    tint: [0.7, 0.12, 0.18],
                },
                RenderEntitySnapshot {
                    id: 7,
                    kind: RenderEntityKind::XpGem,
                    position: Vec3::new(1.5, 0.0, 1.5),
                    yaw_rad: 0.5,
                    radius: 0.22,
                    hit_flash: 0.0,
                    tint: [0.2, 0.95, 0.55],
                },
                RenderEntitySnapshot {
                    id: 8,
                    kind: RenderEntityKind::PickupHeal,
                    position: Vec3::new(-1.5, 0.0, 1.0),
                    yaw_rad: 0.0,
                    radius: 0.28,
                    hit_flash: 0.0,
                    tint: [0.25, 0.95, 0.35],
                },
                RenderEntitySnapshot {
                    id: 9,
                    kind: RenderEntityKind::PickupHeal,
                    position: Vec3::new(2.0, 0.0, -2.0),
                    yaw_rad: 0.3,
                    radius: 0.48,
                    hit_flash: 0.0,
                    tint: [0.95, 0.78, 0.2],
                },
                RenderEntitySnapshot {
                    id: 10,
                    kind: RenderEntityKind::PickupHeal,
                    position: Vec3::new(-2.0, 0.0, -2.0),
                    yaw_rad: 0.7,
                    radius: 0.3,
                    hit_flash: 0.0,
                    tint: [0.2, 0.65, 0.95],
                },
                RenderEntitySnapshot {
                    id: 11,
                    kind: RenderEntityKind::Prop,
                    position: Vec3::new(8.0, 0.0, 8.0),
                    yaw_rad: 0.0,
                    radius: 0.7,
                    hit_flash: 0.0,
                    tint: [0.45, 0.48, 0.55],
                },
            ],
            projectiles: vec![
                ProjectileSnapshot {
                    weapon: WeaponKind::ArcBolt,
                    position: Vec3::new(1.0, 1.0, 0.0),
                    direction: Vec3::new(1.0, 0.0, 0.0),
                    radius: 0.14,
                    color: [0.2, 0.9, 1.0],
                },
                ProjectileSnapshot {
                    weapon: WeaponKind::OrbitBlade,
                    position: Vec3::new(1.8, 1.0, 0.8),
                    direction: Vec3::new(0.0, 0.0, 1.0),
                    radius: 0.16,
                    color: [1.0, 0.78, 0.25],
                },
                ProjectileSnapshot {
                    weapon: WeaponKind::PulseNova,
                    position: Vec3::new(0.0, 0.2, 0.0),
                    direction: Vec3::new(0.0, 1.0, 0.0),
                    radius: 2.2,
                    color: [0.4, 0.85, 1.0],
                },
                ProjectileSnapshot {
                    weapon: WeaponKind::PiercingLance,
                    position: Vec3::new(0.0, 1.0, 2.0),
                    direction: Vec3::new(0.0, 0.0, 1.0),
                    radius: 0.14,
                    color: [0.35, 0.95, 1.0],
                },
                ProjectileSnapshot {
                    weapon: WeaponKind::MeteorOrb,
                    position: Vec3::new(3.0, 2.5, -3.0),
                    direction: Vec3::new(0.0, -1.0, 0.0),
                    radius: 0.42,
                    color: [1.0, 0.62, 0.2],
                },
                ProjectileSnapshot {
                    weapon: WeaponKind::ArcBolt,
                    position: Vec3::new(-1.0, 1.0, -3.0),
                    direction: Vec3::ZERO,
                    radius: 0.2,
                    color: [1.0, 0.1, 0.14],
                },
            ],
            particles: vec![
                ParticleSnapshot {
                    position: Vec3::new(2.0, 0.6, 0.0),
                    size: 0.25,
                    life_ratio: 0.6,
                    color: [1.0, 0.7, 0.3],
                },
                ParticleSnapshot {
                    position: Vec3::new(2.0, 0.6, 0.0),
                    size: 0.25,
                    life_ratio: 0.0,
                    color: [1.0, 0.7, 0.3],
                },
                ParticleSnapshot {
                    position: Vec3::new(2.0, 0.6, 0.0),
                    size: 0.0,
                    life_ratio: 0.5,
                    color: [1.0, 0.7, 0.3],
                },
            ],
            telegraphs: vec![TelegraphRingSnapshot {
                center: Vec3::new(0.0, 1.5, -6.0),
                radius: 3.0,
                progress: 0.65,
                color: [1.0, 0.16, 0.14],
            }],
            ..RenderSceneSnapshot::default()
        };

        let mut batcher = ProceduralSceneBatcher::new();
        batcher.prepare_frame(&scene, 1.0 / 60.0);
        let mesh = batcher.build_mesh_data(&scene);
        assert_valid_mesh(&mesh);

        let mut reusable = MeshData::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MaterialPalette::build_materials(),
        );
        let stats = batcher.build_mesh_into(&scene, &mut reusable);
        assert_eq!(stats.particle_count, 1);
        assert_eq!(stats.enemy_projectile_count, 1);
        assert!(
            reusable
                .submeshes
                .iter()
                .any(|s| s.material_index == MaterialSlot::ArenaFloor.index())
        );
        assert!(
            reusable
                .submeshes
                .iter()
                .any(|s| s.material_index == MaterialSlot::ArenaAccent.index())
        );
    }

    #[test]
    fn high_density_scene_batches_and_reuses_scratch_capacity() {
        let mut entities = Vec::with_capacity(341);
        entities.push(RenderEntitySnapshot {
            id: 0,
            kind: RenderEntityKind::Player,
            position: Vec3::ZERO,
            yaw_rad: 0.0,
            radius: 0.5,
            hit_flash: 0.0,
            tint: [0.2, 0.6, 1.0],
        });
        for i in 0..220u64 {
            let angle = (i as f32) * 0.29;
            let dist = 3.0 + ((i % 15) as f32) * 1.1;
            let kind = match i % 4 {
                0 => EnemyKind::Swarmer,
                1 => EnemyKind::Sprinter,
                2 => EnemyKind::Brute,
                _ => EnemyKind::Spitter,
            };
            entities.push(RenderEntitySnapshot {
                id: i + 1,
                kind: RenderEntityKind::Enemy(kind),
                position: Vec3::new(angle.cos() * dist, 0.0, angle.sin() * dist),
                yaw_rad: angle,
                radius: 0.45,
                hit_flash: if i % 10 == 0 { 0.8 } else { 0.0 },
                tint: [0.9, 0.25, 0.2],
            });
        }
        for i in 0..120u64 {
            let angle = (i as f32) * 0.41;
            entities.push(RenderEntitySnapshot {
                id: 1000 + i,
                kind: RenderEntityKind::XpGem,
                position: Vec3::new(angle.cos() * 6.0, 0.0, angle.sin() * 6.0),
                yaw_rad: angle,
                radius: 0.2,
                hit_flash: 0.0,
                tint: [0.2, 0.9, 0.5],
            });
        }

        let projectiles = (0..100u32)
            .map(|i| {
                let angle = (i as f32) * 0.37;
                let enemy = i % 5 == 0;
                ProjectileSnapshot {
                    weapon: if enemy {
                        WeaponKind::ArcBolt
                    } else {
                        WeaponKind::PiercingLance
                    },
                    position: Vec3::new(angle.cos() * 5.0, 1.0, angle.sin() * 5.0),
                    direction: Vec3::new(angle.cos(), 0.0, angle.sin()),
                    radius: 0.14,
                    color: if enemy {
                        [1.0, 0.1, 0.14]
                    } else {
                        [0.2, 0.9, 1.0]
                    },
                }
            })
            .collect();

        let particles = (0..150u32)
            .map(|i| ParticleSnapshot {
                position: Vec3::new((i as f32) * 0.05, 0.4, 0.0),
                size: 0.18,
                life_ratio: 0.5,
                color: [1.0, 0.72, 0.3],
            })
            .collect();

        let scene = RenderSceneSnapshot {
            arena_half_extent: 28.0,
            entities,
            projectiles,
            particles,
            telegraphs: vec![TelegraphRingSnapshot {
                center: Vec3::new(4.0, 0.0, -4.0),
                radius: 2.5,
                progress: 0.5,
                color: [1.0, 0.18, 0.16],
            }],
            ..RenderSceneSnapshot::default()
        };

        let mut batcher = ProceduralSceneBatcher::new();
        let mut reusable = MeshData::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MaterialPalette::build_materials(),
        );
        let first_stats = batcher.build_mesh_into(&scene, &mut reusable);
        let cap_after_first = batcher.scratch_capacity();
        assert_valid_mesh(&reusable);

        let second_stats = batcher.build_mesh_into(&scene, &mut reusable);
        let cap_after_second = batcher.scratch_capacity();
        assert_eq!(first_stats, second_stats);
        assert_eq!(cap_after_first, cap_after_second);
    }

    #[test]
    fn viewport_bridge_builds_controller_and_pass() {
        let cfg = ViewportBridgeConfig::default();
        assert_eq!(cfg.viewport_id, 1);

        let bridge = ViewportBridge::new(cfg.clone());
        assert_eq!(bridge.config().viewport_id, cfg.viewport_id);

        let mut batcher = ProceduralSceneBatcher::new();
        let scene = RenderSceneSnapshot::default();
        let stats = bridge.sync_renderer_buffered(&mut batcher, &scene);
        assert!(stats.vertex_count > 0);
        let _pass = bridge.build_pass();
    }

    #[test]
    fn player_facing_yaw_matches_world_xz_movement_direction() {
        // 验证 Core 极角（0 => +X, -PI/2 => -Z, +PI/2 => +Z, PI => -X）与玩家前向面罩严格一致。
        let cases = [
            (0.0_f32, 1.0_f32, 0.0_f32),
            (-std::f32::consts::FRAC_PI_2, 0.0, -1.0),
            (std::f32::consts::FRAC_PI_2, 0.0, 1.0),
            (std::f32::consts::PI, -1.0, 0.0),
        ];

        for (core_yaw, expected_dx, expected_dz) in cases {
            let scene = RenderSceneSnapshot {
                arena_half_extent: 12.0,
                entities: vec![RenderEntitySnapshot {
                    id: 1,
                    kind: RenderEntityKind::Player,
                    position: Vec3::ZERO,
                    yaw_rad: core_yaw,
                    radius: 0.6,
                    hit_flash: 0.0,
                    tint: [0.25, 0.7, 1.0],
                }],
                ..RenderSceneSnapshot::default()
            };
            let batcher = ProceduralSceneBatcher::new();
            let mesh = batcher.build_mesh_data(&scene);
            let fx_sub = mesh
                .submeshes
                .iter()
                .find(|s| s.material_index == MaterialSlot::AllyEnergyFx.index())
                .expect("player visor should emit into AllyEnergyFx");
            let start = fx_sub.index_offset as usize;
            let end = start + fx_sub.index_count as usize;
            let mut sum_x = 0.0_f32;
            let mut sum_z = 0.0_f32;
            let count = (end - start) as f32;
            for &idx in &mesh.indices[start..end] {
                let p = mesh.vertices[idx as usize].position;
                sum_x += p[0];
                sum_z += p[2];
            }
            let avg_x = sum_x / count;
            let avg_z = sum_z / count;
            let dot = avg_x * expected_dx + avg_z * expected_dz;
            assert!(
                dot > 0.2,
                "visor center ({avg_x:.3}, {avg_z:.3}) must align with ({expected_dx}, {expected_dz}) for yaw={core_yaw}"
            );
        }
    }

    #[test]
    fn ally_and_enemy_telegraphs_route_to_distinct_material_slots() {
        let scene = RenderSceneSnapshot {
            arena_half_extent: 16.0,
            telegraphs: vec![
                TelegraphRingSnapshot {
                    center: Vec3::new(0.0, 0.05, 0.0),
                    radius: 3.0,
                    progress: 0.5,
                    color: [1.0, 0.16, 0.22],
                },
                TelegraphRingSnapshot {
                    center: Vec3::new(4.0, 0.05, 0.0),
                    radius: 4.0,
                    progress: 0.5,
                    color: [0.35, 0.92, 1.0],
                },
            ],
            ..RenderSceneSnapshot::default()
        };
        let batcher = ProceduralSceneBatcher::new();
        let mesh = batcher.build_mesh_data(&scene);
        assert!(
            mesh.submeshes
                .iter()
                .any(|s| s.material_index == MaterialSlot::TelegraphRing.index())
        );
        assert!(
            mesh.submeshes
                .iter()
                .any(|s| s.material_index == MaterialSlot::AllyEnergyFx.index())
        );
    }
}
