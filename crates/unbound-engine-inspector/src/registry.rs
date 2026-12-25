//! 基于 `#[derive(Inspectable)]` 的确定性组件反射注册表与 `.scene.ron` 双向桥接。

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    ComponentData, ComponentRegistry, EntityBlueprint, LocalId, PrefabAsset, PrefabResolver,
    SceneAsset, SerializedFieldValue, ValidationMode, resolve_scene,
};
use unbound_engine_core::{
    Entity, FieldKind, FieldMeta, FieldValue, GlobalTransform, Inspectable, Parent, Transform,
    World,
};

use crate::error::InspectorError;

/// 可选的实体可读名称组件，供无头观测快照与场景层级树展示。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityName(pub String);

impl EntityName {
    /// 创建具名实体标签组件。
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

/// 可选的实体持久化稳定标识组件（L2 轻量标签，零 L1 运行时耦合）。
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityPersistentId(pub String);

impl EntityPersistentId {
    /// 使用字符串创建持久化实体标识标签。
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// 从无符号 64 位原始持久化编号构造稳定十进制文本标识。
    #[must_use]
    pub fn from_raw_u64(id: u64) -> Self {
        Self(id.to_string())
    }

    /// 返回持久化标识字符串切片。
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 可序列化的字段类型标签，与 [`unbound_engine_core::FieldKind`] 一一对应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SnapshotFieldKind {
    /// 布尔值。
    Bool,
    /// 32 位有符号整数。
    I32,
    /// 64 位有符号整数。
    I64,
    /// 32 位无符号整数。
    U32,
    /// 64 位无符号整数。
    U64,
    /// 平台指针宽度无符号整数。
    Usize,
    /// 单精度浮点数。
    F32,
    /// 双精度浮点数。
    F64,
    /// UTF-8 字符串。
    String,
    /// 二维向量。
    Vec2,
    /// 三维向量。
    Vec3,
    /// 旋转四元数。
    Quat,
}

impl From<FieldKind> for SnapshotFieldKind {
    fn from(kind: FieldKind) -> Self {
        match kind {
            FieldKind::Bool => Self::Bool,
            FieldKind::I32 => Self::I32,
            FieldKind::I64 => Self::I64,
            FieldKind::U32 => Self::U32,
            FieldKind::U64 => Self::U64,
            FieldKind::Usize => Self::Usize,
            FieldKind::F32 => Self::F32,
            FieldKind::F64 => Self::F64,
            FieldKind::String => Self::String,
            FieldKind::Vec2 => Self::Vec2,
            FieldKind::Vec3 => Self::Vec3,
            FieldKind::Quat => Self::Quat,
        }
    }
}

/// 单个可检视字段的纯数据快照（含静态范围与只读元数据）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldSnapshot {
    /// 字段标识符名。
    pub name: String,
    /// Rust 类型名文本。
    pub type_name: String,
    /// 规范化字段类型分类。
    pub kind: SnapshotFieldKind,
    /// 当前序列化字段值。
    pub value: SerializedFieldValue,
    /// 是否只读。
    pub read_only: bool,
    /// 可选下界约束。
    pub min: Option<f64>,
    /// 可选上界约束。
    pub max: Option<f64>,
    /// 可选推荐步长。
    pub step: Option<f64>,
}

/// 单个实体上某个已注册组件的完整字段快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentSnapshot {
    /// 组件稳定注册名。
    pub name: String,
    /// 按静态声明顺序排列的字段快照列表。
    pub fields: Vec<FieldSnapshot>,
}

/// 单个 ECS 实体的确定性观测快照。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntitySnapshot {
    /// 实体编码位（`Entity::to_bits().get()`）。
    pub entity_bits: u64,
    /// 可选实体可读名称。
    pub name: Option<String>,
    /// 可选父实体编码位。
    pub parent_bits: Option<u64>,
    /// 按组件注册名升序排列的已挂载组件快照列表。
    pub components: Vec<ComponentSnapshot>,
}

type InspectFn = Box<dyn Fn(&World, Entity) -> Option<ComponentSnapshot> + Send + Sync>;
type GetFieldFn =
    Box<dyn Fn(&World, Entity, &str) -> Result<FieldValue, InspectorError> + Send + Sync>;
type SetFieldFn = Box<
    dyn Fn(&mut World, Entity, &str, FieldValue) -> Result<FieldValue, InspectorError>
        + Send
        + Sync,
>;
type ExportDataFn =
    Box<dyn Fn(&World, Entity) -> Result<Option<ComponentData>, InspectorError> + Send + Sync>;
type ApplyDataFn =
    Box<dyn Fn(&mut World, Entity, &ComponentData) -> Result<(), InspectorError> + Send + Sync>;

struct RegisteredInspectorComponent {
    metas: &'static [FieldMeta],
    inspect: InspectFn,
    get_field: GetFieldFn,
    set_field: SetFieldFn,
    export_data: ExportDataFn,
    apply_data: ApplyDataFn,
}

/// 面向 `#[derive(Inspectable)]` 组件的确定性静态反射注册表。
///
/// 底层严格使用 `BTreeMap` 按组件名升序存储，保证跨运行、跨平台导出顺序逐字节稳定。
#[derive(Default)]
pub struct InspectorComponentRegistry {
    entries: BTreeMap<String, RegisteredInspectorComponent>,
}

impl fmt::Debug for InspectorComponentRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectorComponentRegistry")
            .field("components", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl InspectorComponentRegistry {
    /// 创建空的组件反射注册表。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 使用类型默认名称（`T::type_name()`）注册一个 `#[derive(Inspectable)]` 组件。
    pub fn register<T>(&mut self)
    where
        T: Inspectable + Send + Sync + 'static,
    {
        self.register_named::<T>(T::type_name());
    }

    /// 使用显式稳定名称注册一个 `#[derive(Inspectable)]` 组件。
    pub fn register_named<T>(&mut self, name: impl Into<String>)
    where
        T: Inspectable + Send + Sync + 'static,
    {
        let comp_name = name.into();
        let comp_name_for_inspect = comp_name.clone();
        let comp_name_for_get = comp_name.clone();
        let comp_name_for_set = comp_name.clone();
        let comp_name_for_apply = comp_name.clone();

        let entry =
            RegisteredInspectorComponent {
                metas: T::fields(),
                inspect: Box::new(move |world, entity| {
                    let comp = world.get::<T>(entity).ok()?;
                    let mut fields = Vec::with_capacity(T::fields().len());
                    for meta in T::fields() {
                        if let Ok(value) = comp.get_field(meta.name) {
                            fields.push(FieldSnapshot {
                                name: meta.name.to_owned(),
                                type_name: meta.type_name.to_owned(),
                                kind: SnapshotFieldKind::from(meta.kind),
                                value: SerializedFieldValue::from(value),
                                read_only: meta.read_only,
                                min: meta.range.and_then(|r| r.min),
                                max: meta.range.and_then(|r| r.max),
                                step: meta.range.and_then(|r| r.step),
                            });
                        }
                    }
                    Some(ComponentSnapshot {
                        name: comp_name_for_inspect.clone(),
                        fields,
                    })
                }),
                get_field: Box::new(move |world, entity, field| {
                    if !world.is_alive(entity) {
                        return Err(InspectorError::EntityNotFound {
                            entity_bits: entity.to_bits().get(),
                        });
                    }
                    let comp =
                        world
                            .get::<T>(entity)
                            .map_err(|_| InspectorError::MissingComponent {
                                entity_bits: entity.to_bits().get(),
                                component: comp_name_for_get.clone(),
                            })?;
                    Ok(comp.get_field(field)?)
                }),
                set_field: Box::new(move |world, entity, field, value| {
                    if !world.is_alive(entity) {
                        return Err(InspectorError::EntityNotFound {
                            entity_bits: entity.to_bits().get(),
                        });
                    }
                    let mut comp = world.get_mut::<T>(entity).map_err(|_| {
                        InspectorError::MissingComponent {
                            entity_bits: entity.to_bits().get(),
                            component: comp_name_for_set.clone(),
                        }
                    })?;
                    let previous = comp.get_field(field)?;
                    comp.set_field(field, value)?;
                    Ok(previous)
                }),
                export_data: Box::new(move |world, entity| {
                    let Ok(comp) = world.get::<T>(entity) else {
                        return Ok(None);
                    };
                    let mut data = ComponentData::new();
                    for meta in T::fields() {
                        if meta.read_only {
                            continue;
                        }
                        let value = comp.get_field(meta.name)?;
                        let serialized = SerializedFieldValue::from(value);
                        data.fields.insert(meta.name.to_owned(), serialized);
                    }
                    Ok(Some(data))
                }),
                apply_data: Box::new(move |world, entity, data| {
                    if !world.is_alive(entity) {
                        return Err(InspectorError::EntityNotFound {
                            entity_bits: entity.to_bits().get(),
                        });
                    }
                    let mut comp = world.get_mut::<T>(entity).map_err(|_| {
                        InspectorError::MissingComponent {
                            entity_bits: entity.to_bits().get(),
                            component: comp_name_for_apply.clone(),
                        }
                    })?;
                    data.apply_to_inspectable(&mut *comp)?;
                    Ok(())
                }),
            };

        self.entries.insert(comp_name, entry);
    }

    /// 返回按名称升序排列的已注册组件名称列表。
    #[must_use]
    pub fn registered_components(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    /// 返回指定已注册组件在确定性升序注册表中的类型位掩码（`1 << idx`，支持前 64 个组件）。
    #[must_use]
    pub fn component_bit(&self, component: &str) -> Option<u64> {
        self.entries
            .keys()
            .enumerate()
            .find(|(_, name)| name.as_str() == component)
            .and_then(|(idx, _)| if idx < 64 { Some(1_u64 << idx) } else { None })
    }

    /// 将一组组件名称合并为确定性 `u64` 类型位掩码（忽略未注册或超出 64 位的组件）。
    #[must_use]
    pub fn component_mask(&self, components: &[&str]) -> u64 {
        let mut mask = 0_u64;
        for name in components {
            if let Some(bit) = self.component_bit(name) {
                mask |= bit;
            }
        }
        mask
    }

    /// 计算实体快照上已挂载组件对应的确定性 `u64` 类型位掩码。
    #[must_use]
    pub fn entity_component_mask(&self, snapshot: &EntitySnapshot) -> u64 {
        let mut mask = 0_u64;
        for comp in &snapshot.components {
            if let Some(bit) = self.component_bit(&comp.name) {
                mask |= bit;
            }
        }
        mask
    }

    /// 查询指定已注册组件的静态字段元数据切片。
    #[must_use]
    pub fn field_metas(&self, component: &str) -> Option<&'static [FieldMeta]> {
        self.entries.get(component).map(|e| e.metas)
    }

    /// 采集单个实体的全部已注册组件快照。
    pub fn inspect_entity(
        &self,
        world: &World,
        entity: Entity,
    ) -> Result<EntitySnapshot, InspectorError> {
        if !world.is_alive(entity) {
            return Err(InspectorError::EntityNotFound {
                entity_bits: entity.to_bits().get(),
            });
        }
        let name = world.get::<EntityName>(entity).ok().map(|n| n.0.clone());
        let parent_bits = world
            .get::<Parent>(entity)
            .ok()
            .map(|p| p.entity().to_bits().get());
        let mut components = Vec::new();
        for entry in self.entries.values() {
            if let Some(snapshot) = (entry.inspect)(world, entity) {
                components.push(snapshot);
            }
        }
        Ok(EntitySnapshot {
            entity_bits: entity.to_bits().get(),
            name,
            parent_bits,
            components,
        })
    }

    /// 读取指定实体上某个组件字段的当前值。
    pub fn get_field(
        &self,
        world: &World,
        entity: Entity,
        component: &str,
        field: &str,
    ) -> Result<FieldValue, InspectorError> {
        let entry =
            self.entries
                .get(component)
                .ok_or_else(|| InspectorError::UnregisteredComponent {
                    component: component.to_owned(),
                })?;
        (entry.get_field)(world, entity, field)
    }

    /// 写入指定实体上某个组件字段的新值，并返回修改前的旧值（供 Undo/Redo 记录）。
    pub fn set_field(
        &self,
        world: &mut World,
        entity: Entity,
        component: &str,
        field: &str,
        value: FieldValue,
    ) -> Result<FieldValue, InspectorError> {
        let entry =
            self.entries
                .get(component)
                .ok_or_else(|| InspectorError::UnregisteredComponent {
                    component: component.to_owned(),
                })?;
        (entry.set_field)(world, entity, field, value)
    }

    /// 导出实体上指定组件的 `unbound_engine_assets::ComponentData`。
    pub fn export_component_data(
        &self,
        world: &World,
        entity: Entity,
        component: &str,
    ) -> Result<ComponentData, InspectorError> {
        let entry =
            self.entries
                .get(component)
                .ok_or_else(|| InspectorError::UnregisteredComponent {
                    component: component.to_owned(),
                })?;
        if !world.is_alive(entity) {
            return Err(InspectorError::EntityNotFound {
                entity_bits: entity.to_bits().get(),
            });
        }
        (entry.export_data)(world, entity)?.ok_or_else(|| InspectorError::MissingComponent {
            entity_bits: entity.to_bits().get(),
            component: component.to_owned(),
        })
    }

    /// 将 `ComponentData` 写回到目标实体的指定组件。
    pub fn apply_component_data(
        &self,
        world: &mut World,
        entity: Entity,
        component: &str,
        data: &ComponentData,
    ) -> Result<(), InspectorError> {
        let entry =
            self.entries
                .get(component)
                .ok_or_else(|| InspectorError::UnregisteredComponent {
                    component: component.to_owned(),
                })?;
        (entry.apply_data)(world, entity, data)
    }

    /// 将当前 ECS [`World`] 中的全部存活实体与已注册可检视组件捕获为确定性 [`SceneAsset`]。
    ///
    /// 实体按 `Entity::to_bits()` 升序遍历，父子层级关系映射为稳定的 [`LocalId`] 索引，
    /// 可直接序列化为 `.scene.ron` 用于持久化导出或 PIE 崩溃自动快照兜底。
    pub fn capture_world_scene(
        &self,
        world: &World,
        scene_name: impl Into<String>,
    ) -> Result<SceneAsset, InspectorError> {
        let sorted_entities = world.entities_sorted();
        let mut entity_to_local = BTreeMap::new();
        for (idx, entity) in sorted_entities.iter().enumerate() {
            entity_to_local.insert(entity.to_bits().get(), LocalId((idx as u64) + 1));
        }

        let mut scene = SceneAsset::new(scene_name);
        for entity in sorted_entities {
            let bits = entity.to_bits().get();
            let local_id = entity_to_local[&bits];
            let name = world
                .get::<EntityName>(entity)
                .ok()
                .map(|n| n.0.clone())
                .unwrap_or_else(|| format!("entity_{}", local_id.0));
            let parent = world
                .get::<Parent>(entity)
                .ok()
                .and_then(|p| entity_to_local.get(&p.entity().to_bits().get()).copied());

            let mut components = BTreeMap::new();
            for (comp_name, entry) in &self.entries {
                if let Some(data) = (entry.export_data)(world, entity)? {
                    components.insert(comp_name.clone(), data);
                }
            }

            scene.entities.push(EntityBlueprint {
                local_id,
                name,
                parent,
                components,
            });
        }
        Ok(scene)
    }

    /// 清空目标 [`World`] 并从 [`SceneAsset`] 确定性重建实体、组件与父子层级。
    pub fn restore_world_scene(
        &self,
        world: &mut World,
        scene: &SceneAsset,
        spawner: &ComponentRegistry,
    ) -> Result<Vec<Entity>, InspectorError> {
        struct NoopPrefabResolver;
        impl PrefabResolver for NoopPrefabResolver {
            fn resolve_prefab(
                &mut self,
                reference: &unbound_engine_assets::AssetRef,
            ) -> Result<
                (unbound_engine_assets::AssetUid, String, PrefabAsset),
                unbound_engine_assets::AssetError,
            > {
                Err(unbound_engine_assets::AssetError::NotFound {
                    reference: reference.describe(),
                })
            }
        }

        let mut resolver = NoopPrefabResolver;
        let resolved = resolve_scene(scene, &mut resolver, ValidationMode::Dev)?;
        *world = World::new();
        let spawned = spawner.spawn_scene(world, &resolved)?;
        for (entity, entity_data) in spawned.iter().zip(resolved.entities.iter()) {
            let _ = world.insert_one(*entity, EntityName::new(entity_data.name.clone()));
        }
        Ok(spawned)
    }
}

/// 根据实体编码位在 [`World`] 中确定性查找存活实体句柄。
#[must_use]
pub fn find_entity_by_bits(world: &World, entity_bits: u64) -> Option<Entity> {
    world
        .entities_sorted()
        .into_iter()
        .find(|e| e.to_bits().get() == entity_bits)
}

/// 从实体上提取确定性持久化标识字符串（优先读取 [`EntityPersistentId`] 组件，
/// 其次回退扫描已注册可检视组件中名为 `"persistent_id"` 的字段）。
#[must_use]
pub(crate) fn extract_entity_persistent_id(
    world: &World,
    entity: Entity,
    snapshot: &EntitySnapshot,
) -> Option<String> {
    if let Ok(pid) = world.get::<EntityPersistentId>(entity) {
        return Some(pid.0.clone());
    }
    for comp in &snapshot.components {
        for field in &comp.fields {
            if field.name == "persistent_id" {
                match &field.value {
                    SerializedFieldValue::String(s) => return Some(s.clone()),
                    SerializedFieldValue::U64(v) => return Some(v.to_string()),
                    SerializedFieldValue::U32(v) => return Some(v.to_string()),
                    SerializedFieldValue::I64(v) => return Some(v.to_string()),
                    SerializedFieldValue::I32(v) => return Some(v.to_string()),
                    SerializedFieldValue::Usize(v) => return Some(v.to_string()),
                    _ => {}
                }
            }
        }
    }
    None
}

/// 从实体上提取确定性世界空间位置 `[x, y, z]`（优先读取 [`GlobalTransform`]，
/// 其次 [`Transform`]，最后回退扫描 `"position"` / `"translation"` 的 `Vec3` 字段）。
#[must_use]
pub(crate) fn extract_entity_world_position(
    world: &World,
    entity: Entity,
    snapshot: &EntitySnapshot,
) -> Option<[f32; 3]> {
    if let Ok(global_tf) = world.get::<GlobalTransform>(entity) {
        let t = global_tf.translation();
        return Some([
            normalize_zero_f32(t.x),
            normalize_zero_f32(t.y),
            normalize_zero_f32(t.z),
        ]);
    }
    if let Ok(local_tf) = world.get::<Transform>(entity) {
        let t = local_tf.translation;
        return Some([
            normalize_zero_f32(t.x),
            normalize_zero_f32(t.y),
            normalize_zero_f32(t.z),
        ]);
    }
    for comp in &snapshot.components {
        for field in &comp.fields {
            if (field.name == "position" || field.name == "translation")
                && let SerializedFieldValue::Vec3([x, y, z]) = field.value
            {
                return Some([
                    normalize_zero_f32(x),
                    normalize_zero_f32(y),
                    normalize_zero_f32(z),
                ]);
            }
        }
    }
    None
}

#[inline]
pub(crate) fn normalize_zero_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}
