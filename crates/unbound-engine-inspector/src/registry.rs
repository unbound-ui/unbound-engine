use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    ComponentData, ComponentRegistry, EntityBlueprint, LocalId, PrefabAsset, PrefabResolver,
    SceneAsset, SerializedFieldValue, ValidationMode, resolve_scene,
};
use unbound_engine_core::inspect::{FieldUiMeta, VariantMeta};
use unbound_engine_core::{
    Entity, FieldKind, FieldMeta, FieldValue, GlobalTransform, Inspectable, Parent, Transform,
    World,
};

use crate::error::InspectorError;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityName(pub String);

impl EntityName {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityPersistentId(pub String);

impl EntityPersistentId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn from_raw_u64(id: u64) -> Self {
        Self(id.to_string())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SnapshotFieldKind {
    Bool,
    I32,
    I64,
    U32,
    U64,
    Usize,
    F32,
    F64,
    String,
    Vec2,
    Vec3,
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
            FieldKind::Enum => Self::String,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldSnapshot {
    pub name: String,
    pub type_name: String,
    pub kind: SnapshotFieldKind,
    pub value: SerializedFieldValue,
    pub read_only: bool,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub step: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tooltip: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_variants: Vec<String>,
}

impl FieldSnapshot {
    #[must_use]
    pub const fn is_enum(&self) -> bool {
        matches!(self.value, SerializedFieldValue::Enum { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentSnapshot {
    pub name: String,
    pub fields: Vec<FieldSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_variant: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_variants: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntitySnapshot {
    pub entity_bits: u64,
    pub name: Option<String>,
    pub parent_bits: Option<u64>,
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
    ui_metas: &'static [FieldUiMeta],
    enum_variants: &'static [VariantMeta],
    field_enum_variants: BTreeMap<String, &'static [VariantMeta]>,
    inspect: InspectFn,
    get_field: GetFieldFn,
    set_field: SetFieldFn,
    export_data: ExportDataFn,
    apply_data: ApplyDataFn,
}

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
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<T>(&mut self)
    where
        T: Inspectable + Send + Sync + 'static,
    {
        self.register_named::<T>(T::type_name());
    }

    pub fn register_named<T>(&mut self, name: impl Into<String>)
    where
        T: Inspectable + Send + Sync + 'static,
    {
        let comp_name = name.into();
        let comp_name_for_inspect = comp_name.clone();
        let comp_name_for_get = comp_name.clone();
        let comp_name_for_set = comp_name.clone();
        let comp_name_for_apply = comp_name.clone();

        let entry = RegisteredInspectorComponent {
            metas: T::fields(),
            ui_metas: T::field_ui_metas(),
            enum_variants: T::enum_variants(),
            field_enum_variants: BTreeMap::new(),
            inspect: Box::new(move |world, entity| {
                let comp = world.get::<T>(entity).ok()?;
                let active_variant = comp.active_variant();
                let active_metas = comp.field_metas();
                let active_ui_metas: &'static [FieldUiMeta] = active_variant
                    .and_then(|variant_name| {
                        T::enum_variants()
                            .iter()
                            .find(|v| v.name == variant_name)
                            .map(|v| v.ui_metas)
                    })
                    .unwrap_or_else(T::field_ui_metas);

                let mut fields = Vec::with_capacity(active_metas.len());
                for meta in active_metas {
                    if let Ok(value) = comp.get_field(meta.name) {
                        let ui_meta = active_ui_metas.iter().find(|u| u.field_name == meta.name);
                        fields.push(FieldSnapshot {
                            name: meta.name.to_owned(),
                            type_name: meta.type_name.to_owned(),
                            kind: SnapshotFieldKind::from(meta.kind),
                            value: SerializedFieldValue::from(value),
                            read_only: meta.read_only,
                            min: meta.range.and_then(|r| r.min),
                            max: meta.range.and_then(|r| r.max),
                            step: meta.range.and_then(|r| r.step),
                            label: ui_meta.and_then(|u| u.label).map(str::to_owned),
                            group: ui_meta.and_then(|u| u.group).map(str::to_owned),
                            tooltip: ui_meta.and_then(|u| u.tooltip).map(str::to_owned),
                            enum_variants: Vec::new(),
                        });
                    }
                }
                let enum_variants = T::enum_variants()
                    .iter()
                    .map(|v| v.name.to_owned())
                    .collect();
                Some(ComponentSnapshot {
                    name: comp_name_for_inspect.clone(),
                    fields,
                    active_variant: active_variant.map(str::to_owned),
                    enum_variants,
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
                let mut comp =
                    world
                        .get_mut::<T>(entity)
                        .map_err(|_| InspectorError::MissingComponent {
                            entity_bits: entity.to_bits().get(),
                            component: comp_name_for_set.clone(),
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
                for meta in comp.field_metas() {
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
                let mut comp =
                    world
                        .get_mut::<T>(entity)
                        .map_err(|_| InspectorError::MissingComponent {
                            entity_bits: entity.to_bits().get(),
                            component: comp_name_for_apply.clone(),
                        })?;
                data.apply_to_inspectable(&mut *comp)?;
                Ok(())
            }),
        };

        self.entries.insert(comp_name, entry);
    }

    pub fn register_field_enum_variants<E>(
        &mut self,
        component: &str,
        field: impl Into<String>,
    ) -> bool
    where
        E: Inspectable,
    {
        self.register_field_enum_variants_slice(component, field, E::enum_variants())
    }

    pub fn register_field_enum_variants_slice(
        &mut self,
        component: &str,
        field: impl Into<String>,
        variants: &'static [VariantMeta],
    ) -> bool {
        let Some(entry) = self.entries.get_mut(component) else {
            return false;
        };
        entry.field_enum_variants.insert(field.into(), variants);
        true
    }

    #[must_use]
    pub fn registered_components(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    #[must_use]
    pub fn component_bit(&self, component: &str) -> Option<u64> {
        self.entries
            .keys()
            .enumerate()
            .find(|(_, name)| name.as_str() == component)
            .and_then(|(idx, _)| if idx < 64 { Some(1_u64 << idx) } else { None })
    }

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

    #[must_use]
    pub fn field_metas(&self, component: &str) -> Option<&'static [FieldMeta]> {
        self.entries.get(component).map(|e| e.metas)
    }

    #[must_use]
    pub fn field_ui_metas(&self, component: &str) -> Option<&'static [FieldUiMeta]> {
        self.entries.get(component).map(|e| e.ui_metas)
    }

    #[must_use]
    pub fn enum_variants(&self, component: &str) -> Option<&'static [VariantMeta]> {
        self.entries.get(component).map(|e| e.enum_variants)
    }

    #[must_use]
    pub fn field_enum_variants(&self, component: &str, field: &str) -> &'static [VariantMeta] {
        self.entries
            .get(component)
            .and_then(|entry| entry.field_enum_variants.get(field).copied())
            .unwrap_or(&[])
    }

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
            if let Some(mut snapshot) = (entry.inspect)(world, entity) {
                for field in &mut snapshot.fields {
                    if let Some(variants) = entry.field_enum_variants.get(&field.name) {
                        field.enum_variants = variants.iter().map(|v| v.name.to_owned()).collect();
                    }
                }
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

#[must_use]
pub fn find_entity_by_bits(world: &World, entity_bits: u64) -> Option<Entity> {
    world
        .entities_sorted()
        .into_iter()
        .find(|e| e.to_bits().get() == entity_bits)
}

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
