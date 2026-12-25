//! 基于 `DirtySet` 的保留式增量渲染桥接与多物体 Instancing / GPU 蒙皮同步。
//!
//! 落实架构总纲 §4.1 / §4.3：
//! - 仅遍历 `DirtySet` 中的 `DirtyDomain::Transform` 与 `DirtyDomain::Render` 变更实体，
//!   严禁每帧全量扫描静态实体或重建合并网格；
//! - 全部结构均基于 `BTreeMap` / `BTreeSet` 维护确定性升序顺序（零 `HashMap`）；
//! - 不重复实现 BVH、视锥剔除或 Render Graph，直接输出 `unbound-3d-render::SceneInstance`
//!   与 `unbound-3d-core::Mat3x4` 骨骼池供上游 `unbound-3d` 消费。

use std::collections::{BTreeMap, BTreeSet};

use unbound_3d_core::{BoundsMode, Mat3x4, MaterialHandle, RenderLayerMask};
use unbound_3d_host::Viewport3DHostController;
use unbound_3d_render::{MeshId, SceneInstance};
use unbound_engine_core::{
    Blake3Hasher, DirtyDomain, DirtySet, Entity, EntityFlags, GlobalTransform, Parent,
    PieParticipant, PreviousTransform, Transform, World,
};

use crate::visibility::{RenderLayer, RenderVisibility, VisibilityPolicy};

/// 挂载在可渲染 ECS 实体上的网格资源池引用组件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RenderMesh {
    /// 上游 `unbound-3d` 多物体网格池中的稳定 [`MeshId`]。
    pub mesh_id: MeshId,
}

impl RenderMesh {
    /// 构造指向指定 [`MeshId`] 的网格引用组件。
    #[inline]
    #[must_use]
    pub const fn new(mesh_id: MeshId) -> Self {
        Self { mesh_id }
    }
}

/// 每实例颜色与 PBR 材质调制覆盖组件（映射至 `SceneInstance` 实例数据流）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderMaterialOverride {
    /// 每实例线性空间颜色与透明度乘子（默认 `[1.0, 1.0, 1.0, 1.0]`）。
    pub base_color_tint: [f32; 4],
    /// 粗糙度倍率（默认 `1.0`）。
    pub roughness_scale: f32,
    /// 金属度偏移（默认 `0.0`）。
    pub metallic_offset: f32,
    /// 自发光倍率（默认 `1.0`）。
    pub emissive_scale: f32,
}

impl Default for RenderMaterialOverride {
    fn default() -> Self {
        Self {
            base_color_tint: [1.0, 1.0, 1.0, 1.0],
            roughness_scale: 1.0,
            metallic_offset: 0.0,
            emissive_scale: 1.0,
        }
    }
}

impl RenderMaterialOverride {
    /// 以指定线性颜色乘子构造材质覆盖组件。
    #[must_use]
    pub const fn with_tint(mut self, tint: [f32; 4]) -> Self {
        self.base_color_tint = tint;
        self
    }

    /// 设置粗糙度倍率、金属度偏移与自发光倍率。
    #[must_use]
    pub const fn with_params(
        mut self,
        roughness_scale: f32,
        metallic_offset: f32,
        emissive_scale: f32,
    ) -> Self {
        self.roughness_scale = roughness_scale;
        self.metallic_offset = metallic_offset;
        self.emissive_scale = emissive_scale;
        self
    }
}

/// 挂载在蒙皮实体上的 GPU 骨骼调色板索引与三态包围盒剔除模式组件。
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RenderSkinning {
    /// 全局 SSBO 48B [`Mat3x4`] 骨骼矩阵池中的起始矩阵偏移。
    pub skin_palette_offset: Option<u32>,
    /// 透传给 `unbound-3d` 视锥/阴影剔除管线的三态包围盒模式。
    pub bounds_mode: BoundsMode,
}

impl RenderSkinning {
    /// 构造指定骨骼偏移与包围盒模式的蒙皮组件。
    #[must_use]
    pub const fn new(skin_palette_offset: Option<u32>, bounds_mode: BoundsMode) -> Self {
        Self {
            skin_palette_offset,
            bounds_mode,
        }
    }
}

/// 全局 SSBO 48B [`Mat3x4`] 骨骼矩阵池资源（存放于 `unbound-engine-core::Resources`）。
///
/// 多个实例化角色可共享同一段骨骼偏移以实现大群共享动画矩阵池，
/// 仅在 `revision` 递增时向 [`Viewport3DHostController`] 推送更新。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SkinMatrixPalette {
    matrices: Vec<Mat3x4>,
    revision: u64,
}

impl SkinMatrixPalette {
    /// 创建空骨骼矩阵池。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            matrices: Vec::new(),
            revision: 0,
        }
    }

    /// 返回当前修订号。
    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// 返回只读骨骼矩阵切片。
    #[inline]
    #[must_use]
    pub fn matrices(&self) -> &[Mat3x4] {
        &self.matrices
    }

    /// 返回矩阵数量。
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.matrices.len()
    }

    /// 判断矩阵池是否为空。
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matrices.is_empty()
    }

    /// 清空矩阵池并在非空时递增修订号。
    pub fn clear(&mut self) {
        if !self.matrices.is_empty() {
            self.matrices.clear();
            self.revision = self.revision.wrapping_add(1);
        }
    }

    /// PIE 退出或场景重建时彻底清空骨骼矩阵池并归零修订号（零残留）。
    pub fn reset_for_pie(&mut self) {
        self.matrices.clear();
        self.revision = 0;
    }

    /// 整体替换骨骼矩阵池并递增修订号。
    pub fn set_matrices(&mut self, matrices: Vec<Mat3x4>) {
        self.matrices = matrices;
        self.revision = self.revision.wrapping_add(1);
    }

    /// 追加一组骨骼矩阵并返回其在池中的起始偏移索引（`u32`）。
    pub fn push_palette(&mut self, joints: &[Mat3x4]) -> u32 {
        let offset = self.matrices.len() as u32;
        self.matrices.extend_from_slice(joints);
        self.revision = self.revision.wrapping_add(1);
        offset
    }
}

/// 单帧 `RenderExtract` 保留式增量同步统计（纯数据，无头确定性可断言）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenderExtractStats {
    /// 累计执行的 `RenderExtract` 帧计数。
    pub frame_index: u64,
    /// 本帧从 `DirtySet` 取出并检查的脏实体总数。
    pub dirty_entities_considered: usize,
    /// 本帧实际发生新增、更新或移除的保留实例总数（静态未脏实体不计入）。
    pub synced_entities: usize,
    /// 本帧新增进入保留表的实例数。
    pub inserted_instances: usize,
    /// 本帧原地增量更新的实例数。
    pub updated_instances: usize,
    /// 本帧因实体销毁或卸载 `RenderMesh` 而移除的实例数。
    pub removed_instances: usize,
    /// 本帧应用了 `PreviousTransform` 与 `alpha` 插值的脏实体数。
    pub interpolated_entities: usize,
    /// 当前保留表持有的总实例数（含隐藏实例）。
    pub retained_total_instances: usize,
    /// 经过粗粒度层掩码、分组与标志过滤后处于可见态的实例数。
    pub visible_submitted_instances: usize,
    /// 当前可见实例覆盖的独立 [`MeshId`] 批次数。
    pub active_mesh_batches: usize,
    /// 本帧是否因全局 [`VisibilityPolicy`] 修订号变化触发了粗粒度显隐重算。
    pub policy_resync_triggered: bool,
    /// 本帧是否向 [`Viewport3DHostController`] 推送了新的实例列表。
    pub host_instances_pushed: bool,
}

#[derive(Debug, Clone, Copy)]
struct RetainedEntry {
    instance_id: u32,
    layers: RenderLayer,
    group_id: Option<u32>,
    local_visible: bool,
    instance: SceneInstance,
}

#[derive(Debug, Clone)]
struct RetainedPieSnapshot {
    entries: BTreeMap<Entity, RetainedEntry>,
    next_instance_id: u32,
    frame_index: u64,
    last_policy_revision: u64,
    instances_revision: u64,
    last_pushed_instances_revision: u64,
    last_pushed_skin_revision: u64,
    last_stats: RenderExtractStats,
}

/// 基于 `DirtySet` 的保留式 ECS -> `unbound-3d` 实例增量同步世界。
///
/// 内部使用 `BTreeMap<Entity, RetainedEntry>` 按实体位序确定性保留实例状态，
/// 仅在实体进入 `DirtyDomain::Transform` 或 `DirtyDomain::Render` 时执行 O(1) 单实体组件读取与更新。
#[derive(Debug)]
pub struct RetainedRenderWorld {
    entries: BTreeMap<Entity, RetainedEntry>,
    next_instance_id: u32,
    frame_index: u64,
    last_policy_revision: u64,
    instances_revision: u64,
    last_pushed_instances_revision: u64,
    last_pushed_skin_revision: u64,
    last_stats: RenderExtractStats,
    pie_snapshot: Option<Box<RetainedPieSnapshot>>,
}

impl Clone for RetainedRenderWorld {
    fn clone(&self) -> Self {
        // 克隆运行态数据时不携带内部 PIE 快照，避免外层容器快照嵌套冗余内存。
        Self {
            entries: self.entries.clone(),
            next_instance_id: self.next_instance_id,
            frame_index: self.frame_index,
            last_policy_revision: self.last_policy_revision,
            instances_revision: self.instances_revision,
            last_pushed_instances_revision: self.last_pushed_instances_revision,
            last_pushed_skin_revision: self.last_pushed_skin_revision,
            last_stats: self.last_stats,
            pie_snapshot: None,
        }
    }
}

impl Default for RetainedRenderWorld {
    fn default() -> Self {
        Self::new()
    }
}

impl RetainedRenderWorld {
    /// 创建空的保留式渲染同步世界。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            next_instance_id: 1,
            frame_index: 0,
            last_policy_revision: 0,
            instances_revision: 0,
            last_pushed_instances_revision: 0,
            last_pushed_skin_revision: 0,
            last_stats: RenderExtractStats {
                frame_index: 0,
                dirty_entities_considered: 0,
                synced_entities: 0,
                inserted_instances: 0,
                updated_instances: 0,
                removed_instances: 0,
                interpolated_entities: 0,
                retained_total_instances: 0,
                visible_submitted_instances: 0,
                active_mesh_batches: 0,
                policy_resync_triggered: false,
                host_instances_pushed: false,
            },
            pie_snapshot: None,
        }
    }

    /// 返回保留表当前持有的实例总数。
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断保留表是否为空。
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回当前实例列表修订号。
    #[inline]
    #[must_use]
    pub const fn instances_revision(&self) -> u64 {
        self.instances_revision
    }

    /// 返回最近一帧 `RenderExtract` 统计快照。
    #[inline]
    #[must_use]
    pub const fn last_stats(&self) -> &RenderExtractStats {
        &self.last_stats
    }

    /// 查询指定实体当前保留的 [`SceneInstance`] 只读引用。
    #[must_use]
    pub fn instance_of(&self, entity: Entity) -> Option<&SceneInstance> {
        self.entries.get(&entity).map(|entry| &entry.instance)
    }

    /// 查询指定实体当前同步的 64 位 [`RenderLayerMask`]。
    #[must_use]
    pub fn layer_mask_of(&self, entity: Entity) -> Option<RenderLayerMask> {
        self.entries
            .get(&entity)
            .map(|entry| entry.instance.layer_mask)
    }

    /// 查询指定实体当前同步的通用 [`MaterialHandle`]。
    #[must_use]
    pub fn material_handle_of(&self, entity: Entity) -> Option<MaterialHandle> {
        self.entries
            .get(&entity)
            .map(|entry| entry.instance.material_handle)
    }

    /// 按确定性 `Entity` 升序导出全部保留的 [`SceneInstance`]（含显隐位）。
    #[must_use]
    pub fn snapshot_instances(&self) -> Vec<SceneInstance> {
        self.entries.values().map(|entry| entry.instance).collect()
    }

    /// 按确定性 `Entity` 升序仅导出当前粗粒度可见的 [`SceneInstance`]。
    #[must_use]
    pub fn visible_instances(&self) -> Vec<SceneInstance> {
        self.entries
            .values()
            .filter(|entry| entry.instance.visible)
            .map(|entry| entry.instance)
            .collect()
    }

    /// 按确定性 `Entity` 升序导出可见且与指定 64 位 [`RenderLayerMask`] 相交的 [`SceneInstance`]。
    #[must_use]
    pub fn visible_instances_in_layer(&self, mask: RenderLayerMask) -> Vec<SceneInstance> {
        self.entries
            .values()
            .filter(|entry| entry.instance.visible && entry.instance.layer_mask.intersects(mask))
            .map(|entry| entry.instance)
            .collect()
    }

    /// 计算保留式渲染世界的 32 字节确定性 `BLAKE3` 状态哈希。
    ///
    /// 严格按 `Entity` 升序覆盖每个保留实例的网格、变换、材质调制、64 位 [`RenderLayerMask`]、
    /// 通用 [`MaterialHandle`]、阴影/显隐状态与蒙皮参数，供 `LayeredWorldHash` 与 PIE 零残留校验消费。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.next_instance_id);
        hasher.write_u64(self.instances_revision);
        hasher.write_u64(self.last_policy_revision);
        hasher.write_u64(self.entries.len() as u64);

        for (&entity, entry) in &self.entries {
            hasher.write_u64(entity.to_bits().get());
            hasher.write_u32(entry.instance_id);
            hasher.write_u32(entry.layers.bits());
            match entry.group_id {
                Some(gid) => {
                    hasher.write_bool(true);
                    hasher.write_u32(gid);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_bool(entry.local_visible);

            let inst = &entry.instance;
            hasher.write_u32(inst.instance_id);
            hasher.write_u32(inst.mesh_id.raw());
            for col in &inst.model_matrix {
                for &v in col {
                    hasher.write_f32(v);
                }
            }
            for &v in &inst.base_color_tint {
                hasher.write_f32(v);
            }
            for &v in &inst.material_params {
                hasher.write_f32(v);
            }
            hasher.write_bool(inst.cast_shadow);
            hasher.write_bool(inst.visible);
            hasher.write_u64(inst.layer_mask.raw());
            hasher.write_u32(inst.material_handle.raw());
            match inst.skin_palette_offset {
                Some(offset) => {
                    hasher.write_bool(true);
                    hasher.write_u32(offset);
                }
                None => hasher.write_bool(false),
            }
            match inst.bounds_mode {
                BoundsMode::ConservativeStatic { padding } => {
                    hasher.write_u32(0);
                    hasher.write_f32(padding);
                }
                BoundsMode::PerJointUnion { world_bounds } => {
                    hasher.write_u32(1);
                    match world_bounds {
                        Some(aabb) => {
                            hasher.write_bool(true);
                            for &v in &aabb.min {
                                hasher.write_f32(v);
                            }
                            for &v in &aabb.max {
                                hasher.write_f32(v);
                            }
                        }
                        None => hasher.write_bool(false),
                    }
                }
                BoundsMode::Disabled => {
                    hasher.write_u32(2);
                }
            }
        }

        hasher.finalize()
    }

    /// 清空保留表并递增修订号。
    pub fn clear(&mut self) {
        if !self.entries.is_empty() {
            self.entries.clear();
            self.instances_revision = self.instances_revision.wrapping_add(1);
        }
    }

    /// PIE 退出或场景重建时彻底清空保留表、实例计数与同步游标（零残留）。
    pub fn reset_for_pie(&mut self) {
        self.entries.clear();
        self.next_instance_id = 1;
        self.frame_index = 0;
        self.last_policy_revision = 0;
        self.instances_revision = 0;
        self.last_pushed_instances_revision = 0;
        self.last_pushed_skin_revision = 0;
        self.last_stats = RenderExtractStats::default();
    }

    /// PIE 退出时同步清空本地保留表与宿主视口控制器的实例、骨骼池及相机状态。
    pub fn reset_for_pie_with_host(&mut self, controller: &Viewport3DHostController) {
        self.reset_for_pie();
        controller.clear_instances();
        controller.clear_skin_matrices();
        controller.set_camera(None);
    }

    /// 消费 `DirtySet` 中的 `Transform` 与 `Render` 脏域，按需增量同步至保留表。
    ///
    /// - 仅遍历脏集合中的实体，绝不扫描全量静态实体；
    /// - 对已销毁或移除 `RenderMesh` 的脏实体自动执行保留表剔除；
    /// - 当全局 [`VisibilityPolicy`] 修订号变化时，仅更新策略影响的可见性位。
    pub fn extract_dirty(
        &mut self,
        world: &World,
        dirty: &mut DirtySet,
        policy: &VisibilityPolicy,
        alpha: f32,
    ) -> RenderExtractStats {
        self.frame_index = self.frame_index.saturating_add(1);
        let safe_alpha = if alpha.is_finite() {
            alpha.clamp(0.0, 1.0)
        } else {
            1.0
        };

        let mut dirty_entities = BTreeSet::new();
        dirty_entities.extend(dirty.take(DirtyDomain::Transform));
        dirty_entities.extend(dirty.take(DirtyDomain::Render));

        let mut stats = RenderExtractStats {
            frame_index: self.frame_index,
            dirty_entities_considered: dirty_entities.len(),
            ..RenderExtractStats::default()
        };

        let mut mutated_instances = false;

        for entity in dirty_entities {
            if !world.is_alive(entity) {
                if self.entries.remove(&entity).is_some() {
                    stats.removed_instances = stats.removed_instances.saturating_add(1);
                    stats.synced_entities = stats.synced_entities.saturating_add(1);
                    mutated_instances = true;
                }
                continue;
            }

            let Ok(mesh_ref) = world.get::<RenderMesh>(entity) else {
                if self.entries.remove(&entity).is_some() {
                    stats.removed_instances = stats.removed_instances.saturating_add(1);
                    stats.synced_entities = stats.synced_entities.saturating_add(1);
                    mutated_instances = true;
                }
                continue;
            };
            let mesh_id = mesh_ref.mesh_id;
            drop(mesh_ref);

            let (model_matrix, used_interpolation) =
                resolve_entity_model_matrix(world, entity, safe_alpha);
            if used_interpolation {
                stats.interpolated_entities = stats.interpolated_entities.saturating_add(1);
            }

            let mat = world
                .get::<RenderMaterialOverride>(entity)
                .map(|r| *r)
                .unwrap_or_default();
            let vis = world
                .get::<RenderVisibility>(entity)
                .map(|r| *r)
                .unwrap_or_default();
            let flag_visible = world
                .get::<EntityFlags>(entity)
                .map(|flags| flags.contains(EntityFlags::VISIBLE))
                .unwrap_or(true);
            let skin = world
                .get::<RenderSkinning>(entity)
                .map(|r| *r)
                .unwrap_or_default();
            // 优先使用实体显式挂载的 64 位 RenderLayerMask；未挂载时由 RenderVisibility::layers 无损升宽。
            let layer_mask = world
                .get::<RenderLayerMask>(entity)
                .map(|r| *r)
                .unwrap_or_else(|_| RenderLayerMask::from_raw(u64::from(vis.layers.bits())));
            let material_handle = world
                .get::<MaterialHandle>(entity)
                .map(|r| *r)
                .unwrap_or(MaterialHandle::INVALID);

            let local_visible = vis.visible && flag_visible;
            let effective_visible = policy.evaluate(local_visible, vis.layers, vis.group_id);

            let (instance_id, is_insert) = if let Some(existing) = self.entries.get(&entity) {
                (existing.instance_id, false)
            } else {
                let id = self.next_instance_id;
                self.next_instance_id = self.next_instance_id.wrapping_add(1).max(1);
                (id, true)
            };

            let instance = SceneInstance::new(instance_id, mesh_id, model_matrix)
                .with_color_tint(mat.base_color_tint)
                .with_material_params(mat.roughness_scale, mat.metallic_offset, mat.emissive_scale)
                .with_cast_shadow(vis.cast_shadow)
                .with_visible(effective_visible)
                .with_layer_mask(layer_mask)
                .with_material_handle(material_handle)
                .with_skin_palette_offset(skin.skin_palette_offset)
                .with_bounds_mode(skin.bounds_mode);

            self.entries.insert(
                entity,
                RetainedEntry {
                    instance_id,
                    layers: vis.layers,
                    group_id: vis.group_id,
                    local_visible,
                    instance,
                },
            );

            if is_insert {
                stats.inserted_instances = stats.inserted_instances.saturating_add(1);
            } else {
                stats.updated_instances = stats.updated_instances.saturating_add(1);
            }
            stats.synced_entities = stats.synced_entities.saturating_add(1);
            mutated_instances = true;
        }

        if policy.revision() != self.last_policy_revision {
            stats.policy_resync_triggered = true;
            for entry in self.entries.values_mut() {
                let effective = policy.evaluate(entry.local_visible, entry.layers, entry.group_id);
                if entry.instance.visible != effective {
                    entry.instance.visible = effective;
                    mutated_instances = true;
                }
            }
            self.last_policy_revision = policy.revision();
        }

        if mutated_instances {
            self.instances_revision = self.instances_revision.wrapping_add(1);
        }

        let mut visible_count = 0usize;
        let mut active_meshes = BTreeSet::new();
        for entry in self.entries.values() {
            if entry.instance.visible {
                visible_count = visible_count.saturating_add(1);
                active_meshes.insert(entry.instance.mesh_id);
            }
        }

        stats.retained_total_instances = self.entries.len();
        stats.visible_submitted_instances = visible_count;
        stats.active_mesh_batches = active_meshes.len();
        self.last_stats = stats;
        stats
    }

    /// 仅在实例或骨骼池修订号变化时，将保留态增量同步至 [`Viewport3DHostController`]。
    ///
    /// 返回 `true` 表示本帧向宿主控制器推送了更新。
    pub fn sync_to_host(
        &mut self,
        controller: &Viewport3DHostController,
        skin_palette: Option<&SkinMatrixPalette>,
    ) -> bool {
        let mut pushed = false;

        if self.instances_revision != self.last_pushed_instances_revision {
            controller.set_instances(self.snapshot_instances());
            self.last_pushed_instances_revision = self.instances_revision;
            self.last_stats.host_instances_pushed = true;
            pushed = true;
        } else {
            self.last_stats.host_instances_pushed = false;
        }

        if let Some(palette) = skin_palette
            && palette.revision() != self.last_pushed_skin_revision
        {
            controller.set_skin_matrices(palette.matrices().to_vec());
            self.last_pushed_skin_revision = palette.revision();
            pushed = true;
        }

        pushed
    }
}

impl PieParticipant for RetainedRenderWorld {
    fn participant_name(&self) -> &'static str {
        "retained_render_world"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(RetainedPieSnapshot {
            entries: self.entries.clone(),
            next_instance_id: self.next_instance_id,
            frame_index: self.frame_index,
            last_policy_revision: self.last_policy_revision,
            instances_revision: self.instances_revision,
            last_pushed_instances_revision: self.last_pushed_instances_revision,
            last_pushed_skin_revision: self.last_pushed_skin_revision,
            last_stats: self.last_stats,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entries = saved.entries;
            self.next_instance_id = saved.next_instance_id;
            self.frame_index = saved.frame_index;
            self.last_policy_revision = saved.last_policy_revision;
            self.instances_revision = saved.instances_revision;
            self.last_pushed_instances_revision = saved.last_pushed_instances_revision;
            self.last_pushed_skin_revision = saved.last_pushed_skin_revision;
            self.last_stats = saved.last_stats;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        RetainedRenderWorld::state_hash(self)
    }
}

fn resolve_entity_model_matrix(
    world: &World,
    entity: Entity,
    alpha: f32,
) -> (unbound_engine_core::Mat4, bool) {
    let has_parent = world.get::<Parent>(entity).is_ok();
    let global = world.get::<GlobalTransform>(entity).ok().map(|g| *g);
    let local = world.get::<Transform>(entity).ok().map(|t| *t);
    let prev = world.get::<PreviousTransform>(entity).ok().map(|p| p.0);

    // 根实体持有 `PreviousTransform` 时，按渲染插值因子 `alpha` 平滑过渡消除高刷抖动。
    if !has_parent
        && let Some(prev_t) = prev
        && let Some(cur_t) = local.or_else(|| global.map(|g| g.to_transform()))
    {
        return (prev_t.lerp(cur_t, alpha).to_matrix(), true);
    }

    if let Some(g) = global {
        return (g.matrix(), false);
    }
    if let Some(t) = local {
        return (t.to_matrix(), false);
    }
    (unbound_engine_core::Mat4::IDENTITY, false)
}
