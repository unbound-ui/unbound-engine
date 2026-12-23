//! 跨帧缓冲复用的程序化 PBR 场景批次合并器。

use unbound_3d_core::{Aabb, CameraState, LightingConfig, MeshData, PbrVertex, Submesh};
use unbound_3d_host::Viewport3DHostController;
use unbound_engine_core::{
    EnemyKind, GamePhase, ParticleSnapshot, ProjectileSnapshot, RenderEntityKind,
    RenderEntitySnapshot, RenderSceneSnapshot, TelegraphRingSnapshot, Vec3, WeaponKind,
};

use crate::SceneRenderer;
use crate::camera::{FollowCameraConfig, FollowCameraRig};
use crate::geometry::{
    MeshSink, append_aligned_prism, append_arena_geometry, append_boss_model, append_cylinder,
    append_elite_ornaments, append_octahedron, append_oriented_box, append_pickup_model,
    append_player_model, append_pyramid, append_ring, is_elite_radius,
};
use crate::materials::{
    HIT_FLASH_MATERIAL_THRESHOLD, MaterialPalette, MaterialSlot, apply_hit_flash_tint,
    is_enemy_projectile, linear_to_srgb, sanitize_linear_color, survivor_lighting_config,
};

/// 跨帧复用的分桶顶点/索引暂存缓冲。
///
/// 按 [`MaterialSlot`] 独立分桶，避免每帧重复堆分配，
/// 并确保输出 [`MeshData`] 每个材质至多产生一个连续 [`Submesh`]。
#[derive(Debug, Clone)]
pub struct BatchScratchBuffers {
    vertices: [Vec<PbrVertex>; MaterialSlot::COUNT],
    indices: [Vec<u32>; MaterialSlot::COUNT],
}

impl Default for BatchScratchBuffers {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchScratchBuffers {
    /// 创建空的 11 桶暂存缓冲。
    #[must_use]
    pub fn new() -> Self {
        Self {
            vertices: std::array::from_fn(|_| Vec::new()),
            indices: std::array::from_fn(|_| Vec::new()),
        }
    }

    /// 清空全部桶内元素但保留已分配堆容量。
    pub fn clear(&mut self) {
        for verts in &mut self.vertices {
            verts.clear();
        }
        for idx in &mut self.indices {
            idx.clear();
        }
    }

    /// 根据场景实体规模预估各核心桶容量，减少首帧及常规帧扩容次数。
    pub fn reserve_for_scene(&mut self, scene: &RenderSceneSnapshot) {
        let entity_count = scene.entities.len();
        let proj_count = scene.projectiles.len();
        let particle_count = scene.particles.len();
        let telegraph_count = scene.telegraphs.len();

        self.reserve_slot(MaterialSlot::ArenaFloor, 256, 384);
        self.reserve_slot(MaterialSlot::ArenaAccent, 1024, 1536);
        self.reserve_slot(
            MaterialSlot::OpaqueUnit,
            entity_count * 24,
            entity_count * 36,
        );
        self.reserve_slot(
            MaterialSlot::ArmoredUnit,
            entity_count * 12,
            entity_count * 18,
        );
        self.reserve_slot(MaterialSlot::HitFlash, entity_count * 4, entity_count * 6);
        self.reserve_slot(MaterialSlot::AllyEnergyFx, proj_count * 24, proj_count * 36);
        self.reserve_slot(MaterialSlot::AllyImpactFx, proj_count * 16, proj_count * 24);
        self.reserve_slot(
            MaterialSlot::EnemyDangerFx,
            proj_count * 12,
            proj_count * 18,
        );
        self.reserve_slot(
            MaterialSlot::PickupGlow,
            entity_count * 12,
            entity_count * 18,
        );
        self.reserve_slot(
            MaterialSlot::TelegraphRing,
            telegraph_count * 192,
            telegraph_count * 288,
        );
        self.reserve_slot(
            MaterialSlot::DeathDebris,
            particle_count * 24,
            particle_count * 36,
        );
    }

    /// 返回所有桶当前累计顶点总数。
    #[must_use]
    pub fn total_vertices(&self) -> usize {
        self.vertices.iter().map(Vec::len).sum()
    }

    /// 返回所有桶当前累计索引总数。
    #[must_use]
    pub fn total_indices(&self) -> usize {
        self.indices.iter().map(Vec::len).sum()
    }

    /// 返回所有桶累计预分配容量 `(vertex_capacity, index_capacity)`。
    #[must_use]
    pub fn total_capacity(&self) -> (usize, usize) {
        let v_cap = self.vertices.iter().map(Vec::capacity).sum();
        let i_cap = self.indices.iter().map(Vec::capacity).sum();
        (v_cap, i_cap)
    }

    fn reserve_slot(&mut self, slot: MaterialSlot, verts: usize, idx: usize) {
        let i = slot.index();
        if self.vertices[i].capacity() < verts {
            self.vertices[i].reserve(verts - self.vertices[i].len());
        }
        if self.indices[i].capacity() < idx {
            self.indices[i].reserve(idx - self.indices[i].len());
        }
    }
}

/// 单帧批次合并统计信息。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchStats {
    /// 合并后的总顶点数。
    pub vertex_count: usize,
    /// 合并后的总索引数。
    pub index_count: usize,
    /// 生成的子网格数量。
    pub submesh_count: usize,
    /// 本帧处理的实体数量。
    pub entity_count: usize,
    /// 本帧处理的投射物数量。
    pub projectile_count: usize,
    /// 本帧实际渲染的存活粒子数量。
    pub particle_count: usize,
    /// 本帧渲染的地面预警圈数量。
    pub telegraph_count: usize,
    /// 触发 [`MaterialSlot::HitFlash`] 材质的受击实体数量。
    pub hit_flash_entities: usize,
    /// 识别为敌方猩红弹幕的投射物数量。
    pub enemy_projectile_count: usize,
}

/// CPU 端程序化场景批次合并器。
///
/// 因上游 `unbound-3d-render` 为单 `MeshData` + 多 `Submesh` 架构，
/// 此组件将竞技场、实体、投射物、粒子与地面预警圈统一打包为单个 [`MeshData`]。
#[derive(Debug)]
pub struct ProceduralSceneBatcher {
    camera_rig: FollowCameraRig,
    lighting: LightingConfig,
    scratch: BatchScratchBuffers,
    last_stats: BatchStats,
}

impl Default for ProceduralSceneBatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ProceduralSceneBatcher {
    /// 创建带高对比冷暖光照与默认斜俯视相机的批次合并器。
    #[must_use]
    pub fn new() -> Self {
        Self::with_camera_config(FollowCameraConfig::default())
    }

    /// 使用自定义跟随相机配置创建批次合并器。
    #[must_use]
    pub fn with_camera_config(config: FollowCameraConfig) -> Self {
        Self {
            camera_rig: FollowCameraRig::with_config(config),
            lighting: survivor_lighting_config(),
            scratch: BatchScratchBuffers::new(),
            last_stats: BatchStats::default(),
        }
    }

    /// 获取只读相机控制器引用。
    #[must_use]
    pub const fn camera_rig(&self) -> &FollowCameraRig {
        &self.camera_rig
    }

    /// 获取可变相机控制器引用（例如外部触发震屏脉冲）。
    pub fn camera_rig_mut(&mut self) -> &mut FollowCameraRig {
        &mut self.camera_rig
    }

    /// 返回最近一次缓冲式批次构建的统计摘要。
    #[must_use]
    pub const fn last_stats(&self) -> BatchStats {
        self.last_stats
    }

    /// 返回内部跨帧暂存缓冲当前容量 `(vertex_capacity, index_capacity)`。
    #[must_use]
    pub fn scratch_capacity(&self) -> (usize, usize) {
        self.scratch.total_capacity()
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

    /// 复用内部暂存缓冲将场景同步至宿主控制器，并返回本帧统计数据。
    pub fn sync_to_host_buffered(
        &mut self,
        host: &Viewport3DHostController,
        scene: &RenderSceneSnapshot,
    ) -> BatchStats {
        let mut mesh = MeshData::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MaterialPalette::build_materials(),
        );
        let stats = self.build_mesh_into(scene, &mut mesh);
        host.set_camera(Some(self.camera_state()));
        host.set_lighting(self.lighting_config());
        host.set_mesh(mesh);
        stats
    }

    /// 复用跨帧暂存缓冲与目标 [`MeshData`] 容量构建合并网格。
    pub fn build_mesh_into(
        &mut self,
        scene: &RenderSceneSnapshot,
        out: &mut MeshData,
    ) -> BatchStats {
        self.scratch.clear();
        self.scratch.reserve_for_scene(scene);
        let stats = Self::populate_buckets(&mut self.scratch, scene);
        self.last_stats = stats;

        let total_verts = self.scratch.total_vertices();
        let total_idx = self.scratch.total_indices();

        out.vertices.clear();
        out.indices.clear();
        out.submeshes.clear();
        if out.vertices.capacity() < total_verts {
            out.vertices.reserve(total_verts);
        }
        if out.indices.capacity() < total_idx {
            out.indices.reserve(total_idx);
        }
        if out.materials.len() != MaterialSlot::COUNT {
            out.materials = MaterialPalette::build_materials();
        }

        for slot in MaterialSlot::ALL {
            let i = slot.index();
            let bucket_verts = &self.scratch.vertices[i];
            let bucket_idx = &self.scratch.indices[i];
            if bucket_idx.is_empty() {
                continue;
            }
            let vertex_base = out.vertices.len() as u32;
            let index_offset = out.indices.len() as u32;
            out.vertices.extend_from_slice(bucket_verts);
            out.indices
                .extend(bucket_idx.iter().map(|idx| idx + vertex_base));
            out.submeshes
                .push(Submesh::new(index_offset, bucket_idx.len() as u32, i));
        }

        out.bounds = Aabb::from_vertices(&out.vertices);
        BatchStats {
            vertex_count: out.vertices.len(),
            index_count: out.indices.len(),
            submesh_count: out.submeshes.len(),
            ..stats
        }
    }

    fn populate_buckets(
        scratch: &mut BatchScratchBuffers,
        scene: &RenderSceneSnapshot,
    ) -> BatchStats {
        let mut stats = BatchStats::default();

        let [
            floor_v,
            accent_v,
            body_v,
            armor_v,
            flash_v,
            ally_e_v,
            ally_i_v,
            danger_v,
            glow_v,
            ring_v,
            debris_v,
        ] = &mut scratch.vertices;
        let [
            floor_i,
            accent_i,
            body_i,
            armor_i,
            flash_i,
            ally_e_i,
            ally_i_i,
            danger_i,
            glow_i,
            ring_i,
            debris_i,
        ] = &mut scratch.indices;

        // 1. 竞技场棋盘地面与边界锚点灯塔。
        let half_arena = if scene.arena_half_extent.is_finite() {
            scene.arena_half_extent.max(8.0)
        } else {
            8.0
        };
        append_arena_geometry(floor_v, floor_i, accent_v, accent_i, half_arena);

        // 2. 角色、敌人、精英、Boss、掉落物与场景装饰。
        for entity in &scene.entities {
            if !is_finite_vec3(entity.position) {
                continue;
            }
            stats.entity_count += 1;
            let flash = if entity.hit_flash.is_finite() {
                entity.hit_flash.clamp(0.0, 1.0)
            } else {
                0.0
            };
            let use_flash_slot = flash >= HIT_FLASH_MATERIAL_THRESHOLD;
            if use_flash_slot {
                stats.hit_flash_entities += 1;
            }
            let linear_tint = apply_hit_flash_tint(entity.tint, flash);
            let srgb_color = linear_to_srgb(linear_tint);

            let body_sink = if use_flash_slot {
                MeshSink::new(&mut *flash_v, &mut *flash_i)
            } else {
                MeshSink::new(&mut *body_v, &mut *body_i)
            };
            let mut sinks = EntitySinks {
                body: body_sink,
                armor: MeshSink::new(&mut *armor_v, &mut *armor_i),
                accent: MeshSink::new(&mut *accent_v, &mut *accent_i),
                ally_fx: MeshSink::new(&mut *ally_e_v, &mut *ally_e_i),
                danger: MeshSink::new(&mut *danger_v, &mut *danger_i),
                glow: MeshSink::new(&mut *glow_v, &mut *glow_i),
            };
            Self::emit_entity(entity, srgb_color, &mut sinks);
        }

        // 3. 我方 5 种武器投射物与敌方猩红弹幕。
        for proj in &scene.projectiles {
            if !is_finite_vec3(proj.position) {
                continue;
            }
            stats.projectile_count += 1;
            if is_enemy_projectile(proj.color) {
                stats.enemy_projectile_count += 1;
                Self::emit_enemy_projectile(proj, danger_v, danger_i);
            } else {
                Self::emit_ally_projectile(proj, ally_e_v, ally_e_i, ally_i_v, ally_i_i);
            }
        }

        // 4. 死亡碎裂晶体粒子（跳过已消亡或非正尺寸）。
        for particle in &scene.particles {
            if !is_finite_vec3(particle.position)
                || !particle.life_ratio.is_finite()
                || !particle.size.is_finite()
                || particle.life_ratio <= 0.0
                || particle.size <= 0.0
            {
                continue;
            }
            stats.particle_count += 1;
            Self::emit_particle(particle, debris_v, debris_i);
        }

        // 5. 地面预警圈与技能冲击波（敌方红圈走 TelegraphRing，我方技能圈按冷暖色分流至我方特效槽）。
        for ring in &scene.telegraphs {
            if !is_finite_vec3(ring.center) {
                continue;
            }
            stats.telegraph_count += 1;
            let linear = sanitize_linear_color(ring.color);
            if is_enemy_projectile(linear) {
                Self::emit_telegraph(ring, ring_v, ring_i);
            } else if linear[0] > linear[2] * 1.35 {
                Self::emit_telegraph(ring, ally_i_v, ally_i_i);
            } else {
                Self::emit_telegraph(ring, ally_e_v, ally_e_i);
            }
        }

        stats.vertex_count = scratch.total_vertices();
        stats.index_count = scratch.total_indices();
        stats.submesh_count = scratch.indices.iter().filter(|b| !b.is_empty()).count();
        stats
    }

    fn emit_entity(
        entity: &RenderEntitySnapshot,
        srgb_color: [f32; 3],
        sinks: &mut EntitySinks<'_>,
    ) {
        let r = if entity.radius.is_finite() {
            entity.radius.max(0.1)
        } else {
            0.3
        };
        let pos = entity.position;
        let yaw = core_yaw_to_render_yaw(entity.yaw_rad);

        match entity.kind {
            RenderEntityKind::Player => {
                append_player_model(
                    &mut sinks.body,
                    &mut sinks.armor,
                    &mut sinks.ally_fx,
                    pos,
                    yaw,
                    r,
                    srgb_color,
                );
            }
            RenderEntityKind::Enemy(kind) => match kind {
                EnemyKind::Swarmer => {
                    append_oriented_box(
                        sinks.body.vertices,
                        sinks.body.indices,
                        [pos.x, pos.y + r * 0.65, pos.z],
                        [r * 0.85, r * 0.52, r * 0.78],
                        yaw,
                        srgb_color,
                    );
                    if is_elite_radius(r, 0.68) {
                        append_elite_ornaments(
                            sinks.armor.vertices,
                            sinks.armor.indices,
                            sinks.accent.vertices,
                            sinks.accent.indices,
                            pos,
                            yaw,
                            r,
                        );
                    }
                }
                EnemyKind::Sprinter => {
                    // 前倾冲锋体：尖锥朝前表达高速突进语义。
                    append_aligned_prism(
                        sinks.body.vertices,
                        sinks.body.indices,
                        [pos.x, pos.y + r * 0.75, pos.z],
                        [yaw.sin(), 0.12, yaw.cos()],
                        r * 0.55,
                        r * 1.15,
                        srgb_color,
                    );
                    append_pyramid(
                        sinks.body.vertices,
                        sinks.body.indices,
                        [pos.x, pos.y + r * 1.1, pos.z],
                        r * 0.42,
                        r * 0.95,
                        yaw,
                        srgb_color,
                    );
                    if is_elite_radius(r, 0.72) {
                        append_elite_ornaments(
                            sinks.armor.vertices,
                            sinks.armor.indices,
                            sinks.accent.vertices,
                            sinks.accent.indices,
                            pos,
                            yaw,
                            r,
                        );
                    }
                }
                EnemyKind::Brute => {
                    // 宽厚重装体：躯干 + 金属护甲板。
                    append_oriented_box(
                        sinks.body.vertices,
                        sinks.body.indices,
                        [pos.x, pos.y + r * 1.15, pos.z],
                        [r * 1.05, r * 1.05, r * 0.88],
                        yaw,
                        srgb_color,
                    );
                    append_oriented_box(
                        sinks.armor.vertices,
                        sinks.armor.indices,
                        [pos.x, pos.y + r * 1.65, pos.z],
                        [r * 1.18, r * 0.34, r * 0.72],
                        yaw,
                        [0.64, 0.68, 0.75],
                    );
                    if is_elite_radius(r, 0.95) {
                        append_elite_ornaments(
                            sinks.armor.vertices,
                            sinks.armor.indices,
                            sinks.accent.vertices,
                            sinks.accent.indices,
                            pos,
                            yaw,
                            r,
                        );
                    }
                }
                EnemyKind::Spitter => {
                    // 高挑施法体 + 头顶悬空猩红法球。
                    append_cylinder(
                        sinks.body.vertices,
                        sinks.body.indices,
                        [pos.x, pos.y, pos.z],
                        r * 0.56,
                        r * 2.25,
                        8,
                        srgb_color,
                    );
                    append_octahedron(
                        sinks.danger.vertices,
                        sinks.danger.indices,
                        [pos.x, pos.y + r * 2.95, pos.z],
                        r * 0.38,
                        1.25,
                        yaw,
                        [1.0, 0.85, 0.88],
                    );
                    if is_elite_radius(r, 0.72) {
                        append_elite_ornaments(
                            sinks.armor.vertices,
                            sinks.armor.indices,
                            sinks.accent.vertices,
                            sinks.accent.indices,
                            pos,
                            yaw,
                            r,
                        );
                    }
                }
                EnemyKind::Boss => {
                    append_boss_model(
                        &mut sinks.body,
                        &mut sinks.armor,
                        &mut sinks.danger,
                        pos,
                        yaw,
                        r,
                        srgb_color,
                    );
                }
            },
            RenderEntityKind::XpGem => {
                append_octahedron(
                    sinks.glow.vertices,
                    sinks.glow.indices,
                    [pos.x, pos.y + r * 1.35, pos.z],
                    r * 0.9,
                    1.55,
                    yaw,
                    srgb_color,
                );
            }
            RenderEntityKind::PickupHeal => {
                append_pickup_model(
                    &mut sinks.glow,
                    &mut sinks.armor,
                    pos,
                    yaw,
                    r,
                    sanitize_linear_color(entity.tint),
                    srgb_color,
                );
            }
            RenderEntityKind::Prop => {
                append_cylinder(
                    sinks.armor.vertices,
                    sinks.armor.indices,
                    [pos.x, pos.y, pos.z],
                    r * 0.85,
                    r * 2.8,
                    8,
                    srgb_color,
                );
                append_pyramid(
                    sinks.armor.vertices,
                    sinks.armor.indices,
                    [pos.x, pos.y + r * 2.8, pos.z],
                    r * 0.65,
                    r * 0.95,
                    yaw,
                    srgb_color,
                );
            }
        }
    }

    fn emit_enemy_projectile(
        proj: &ProjectileSnapshot,
        danger_v: &mut Vec<PbrVertex>,
        danger_i: &mut Vec<u32>,
    ) {
        let r = if proj.radius.is_finite() {
            proj.radius.max(0.1)
        } else {
            0.14
        };
        let color = linear_to_srgb(sanitize_linear_color(proj.color));
        append_octahedron(
            danger_v,
            danger_i,
            proj.position.to_array(),
            r * 1.15,
            1.15,
            0.0,
            color,
        );
    }

    fn emit_ally_projectile(
        proj: &ProjectileSnapshot,
        ally_e_v: &mut Vec<PbrVertex>,
        ally_e_i: &mut Vec<u32>,
        ally_i_v: &mut Vec<PbrVertex>,
        ally_i_i: &mut Vec<u32>,
    ) {
        let r = if proj.radius.is_finite() {
            proj.radius.max(0.08)
        } else {
            0.12
        };
        let pos = proj.position.to_array();
        let dir = proj.direction.to_array();
        let color = linear_to_srgb(sanitize_linear_color(proj.color));

        match proj.weapon {
            WeaponKind::ArcBolt => {
                append_aligned_prism(ally_e_v, ally_e_i, pos, dir, r * 0.65, r * 2.2, color);
            }
            WeaponKind::OrbitBlade => {
                append_aligned_prism(ally_i_v, ally_i_i, pos, dir, r * 0.9, r * 1.5, color);
                append_octahedron(ally_i_v, ally_i_i, pos, r * 0.95, 0.5, 0.0, color);
            }
            WeaponKind::PulseNova => {
                append_ring(ally_i_v, ally_i_i, pos, r * 0.72, r * 1.05, 14, color);
            }
            WeaponKind::PiercingLance => {
                append_aligned_prism(ally_e_v, ally_e_i, pos, dir, r * 0.45, r * 4.2, color);
            }
            WeaponKind::MeteorOrb => {
                append_octahedron(ally_i_v, ally_i_i, pos, r * 1.25, 1.0, 0.0, color);
                append_ring(
                    ally_i_v,
                    ally_i_i,
                    [pos[0], (pos[1] - r * 0.4).max(0.04), pos[2]],
                    r * 0.9,
                    r * 1.35,
                    12,
                    color,
                );
            }
        }
    }

    fn emit_particle(
        particle: &ParticleSnapshot,
        debris_v: &mut Vec<PbrVertex>,
        debris_i: &mut Vec<u32>,
    ) {
        let life = particle.life_ratio.clamp(0.0, 1.0);
        let s = (particle.size * life).max(0.03);
        let color = linear_to_srgb(sanitize_linear_color(particle.color));
        append_octahedron(
            debris_v,
            debris_i,
            particle.position.to_array(),
            s,
            1.2,
            life * std::f32::consts::PI,
            color,
        );
    }

    fn emit_telegraph(
        ring: &TelegraphRingSnapshot,
        ring_v: &mut Vec<PbrVertex>,
        ring_i: &mut Vec<u32>,
    ) {
        let r = if ring.radius.is_finite() {
            ring.radius.max(0.2)
        } else {
            0.5
        };
        let progress = if ring.progress.is_finite() {
            ring.progress.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let y = ring.center.y + 0.02;
        let center = [ring.center.x, y, ring.center.z];
        let color = linear_to_srgb(sanitize_linear_color(ring.color));

        // 固定外边界警示环。
        let outer_thickness = (r * 0.09).clamp(0.06, 0.22);
        append_ring(
            ring_v,
            ring_i,
            center,
            (r - outer_thickness).max(0.05),
            r,
            24,
            color,
        );

        // 随 progress 扩张的蓄力内环。
        if progress > 0.02 {
            let inner_outer = (r * progress).max(0.08);
            let inner_inner = (inner_outer - outer_thickness * 1.4).max(0.0);
            append_ring(
                ring_v,
                ring_i,
                [center[0], y + 0.005, center[2]],
                inner_inner,
                inner_outer,
                20,
                color,
            );
        }
    }
}

impl SceneRenderer for ProceduralSceneBatcher {
    fn prepare_frame(&mut self, scene: &RenderSceneSnapshot, delta_seconds: f32) {
        if scene.phase == GamePhase::Playing {
            self.camera_rig.update(scene.camera_target, delta_seconds);
        } else {
            self.camera_rig.clear_shake();
            let mut calm_target = scene.camera_target;
            calm_target.shake_intensity = 0.0;
            self.camera_rig.update(calm_target, delta_seconds);
        }
    }

    fn build_mesh_data(&self, scene: &RenderSceneSnapshot) -> MeshData {
        let mut scratch = BatchScratchBuffers::new();
        scratch.reserve_for_scene(scene);
        Self::populate_buckets(&mut scratch, scene);

        let mut vertices = Vec::with_capacity(scratch.total_vertices());
        let mut indices = Vec::with_capacity(scratch.total_indices());
        let mut submeshes = Vec::with_capacity(MaterialSlot::COUNT);
        let materials = MaterialPalette::build_materials();

        for slot in MaterialSlot::ALL {
            let i = slot.index();
            let bucket_verts = &scratch.vertices[i];
            let bucket_idx = &scratch.indices[i];
            if bucket_idx.is_empty() {
                continue;
            }
            let vertex_base = vertices.len() as u32;
            let index_offset = indices.len() as u32;
            vertices.extend_from_slice(bucket_verts);
            indices.extend(bucket_idx.iter().map(|idx| idx + vertex_base));
            submeshes.push(Submesh::new(index_offset, bucket_idx.len() as u32, i));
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

struct EntitySinks<'a> {
    body: MeshSink<'a>,
    armor: MeshSink<'a>,
    accent: MeshSink<'a>,
    ally_fx: MeshSink<'a>,
    danger: MeshSink<'a>,
    glow: MeshSink<'a>,
}

fn is_finite_vec3(v: Vec3) -> bool {
    v.x.is_finite() && v.y.is_finite() && v.z.is_finite()
}

/// 将核心仿真约定的极角（`atan2(dz, dx)`，`0` 弧度指向 `+X`）
/// 转换为渲染模型局部 `+Z` 前向的绕 Y 轴旋转角。
///
/// 经 `rotate_y([0, 0, 1], sin, cos) = [sin, 0, cos]` 验证：
/// 当 `render_yaw = FRAC_PI_2 - core_yaw` 时，前向向量精确落在 `[cos(core_yaw), 0, sin(core_yaw)]`。
#[must_use]
pub fn core_yaw_to_render_yaw(core_yaw_rad: f32) -> f32 {
    if core_yaw_rad.is_finite() {
        std::f32::consts::FRAC_PI_2 - core_yaw_rad
    } else {
        std::f32::consts::FRAC_PI_2
    }
}
