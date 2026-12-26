use std::collections::{BTreeMap, BTreeSet};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_core::inspect::VariantMeta;
use unbound_engine_core::{Entity, FieldValue, Inspectable, Quat, Vec2, Vec3, World, set_parent};

use crate::error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
use crate::handle::{Asset, FallbackAsset};
use crate::loader::AssetLoader;
use crate::meta::AssetMeta;
use crate::uid::{AssetKind, AssetRef, AssetUid};

pub const SCENE_SCHEMA_VERSION: u32 = 1;

pub const PREFAB_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LocalId(pub u64);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SerializedFieldValue {
    Bool(bool),
    I32(i32),
    I64(i64),
    U32(u32),
    U64(u64),
    Usize(usize),
    F32(f32),
    F64(f64),
    String(String),
    Vec2([f32; 2]),
    Vec3([f32; 3]),
    Quat([f32; 4]),
    Enum {
        variant: String,
        #[serde(default)]
        fields: BTreeMap<String, SerializedFieldValue>,
    },
}

impl From<&FieldValue> for SerializedFieldValue {
    fn from(value: &FieldValue) -> Self {
        match value {
            FieldValue::Bool(v) => Self::Bool(*v),
            FieldValue::I32(v) => Self::I32(*v),
            FieldValue::I64(v) => Self::I64(*v),
            FieldValue::U32(v) => Self::U32(*v),
            FieldValue::U64(v) => Self::U64(*v),
            FieldValue::Usize(v) => Self::Usize(*v),
            FieldValue::F32(v) => Self::F32(*v),
            FieldValue::F64(v) => Self::F64(*v),
            FieldValue::String(v) => Self::String(v.clone()),
            FieldValue::Vec2(v) => Self::Vec2(v.to_array()),
            FieldValue::Vec3(v) => Self::Vec3(v.to_array()),
            FieldValue::Quat(v) => Self::Quat(v.to_array()),
            FieldValue::Enum { variant, fields } => Self::Enum {
                variant: (*variant).to_owned(),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.clone(), Self::from(v)))
                    .collect(),
            },
        }
    }
}

impl From<FieldValue> for SerializedFieldValue {
    fn from(value: FieldValue) -> Self {
        Self::from(&value)
    }
}

impl SerializedFieldValue {
    pub fn validate_finite(&self) -> Result<(), AssetError> {
        match self {
            Self::Bool(_)
            | Self::I32(_)
            | Self::I64(_)
            | Self::U32(_)
            | Self::U64(_)
            | Self::Usize(_)
            | Self::String(_) => Ok(()),
            Self::F32(v) => {
                if !v.is_finite() {
                    return Err(AssetError::Serialize {
                        message: String::from("non-finite f32 field value"),
                    });
                }
                Ok(())
            }
            Self::F64(v) => {
                if !v.is_finite() {
                    return Err(AssetError::Serialize {
                        message: String::from("non-finite f64 field value"),
                    });
                }
                Ok(())
            }
            Self::Vec2(arr) => {
                if !arr.iter().all(|v| v.is_finite()) {
                    return Err(AssetError::Serialize {
                        message: String::from("non-finite Vec2 field value"),
                    });
                }
                Ok(())
            }
            Self::Vec3(arr) => {
                if !arr.iter().all(|v| v.is_finite()) {
                    return Err(AssetError::Serialize {
                        message: String::from("non-finite Vec3 field value"),
                    });
                }
                Ok(())
            }
            Self::Quat(arr) => {
                if !arr.iter().all(|v| v.is_finite()) {
                    return Err(AssetError::Serialize {
                        message: String::from("non-finite Quat field value"),
                    });
                }
                let len_sq = Quat::from_array(*arr).length_squared();
                if !len_sq.is_finite() || len_sq <= f32::EPSILON {
                    return Err(AssetError::Serialize {
                        message: String::from("invalid quaternion with zero or non-finite norm"),
                    });
                }
                Ok(())
            }
            Self::Enum { fields, .. } => {
                for value in fields.values() {
                    value.validate_finite()?;
                }
                Ok(())
            }
        }
    }

    pub fn try_from_field_value(value: &FieldValue) -> Result<Self, AssetError> {
        let serialized = Self::from(value);
        serialized.validate_finite()?;
        Ok(serialized)
    }

    #[must_use]
    pub fn to_field_value(&self) -> FieldValue {
        match self {
            Self::Bool(v) => FieldValue::Bool(*v),
            Self::I32(v) => FieldValue::I32(*v),
            Self::I64(v) => FieldValue::I64(*v),
            Self::U32(v) => FieldValue::U32(*v),
            Self::U64(v) => FieldValue::U64(*v),
            Self::Usize(v) => FieldValue::Usize(*v),
            Self::F32(v) => FieldValue::F32(*v),
            Self::F64(v) => FieldValue::F64(*v),
            Self::String(v) => FieldValue::String(v.clone()),
            Self::Vec2(v) => FieldValue::Vec2(Vec2::from_array(*v)),
            Self::Vec3(v) => FieldValue::Vec3(Vec3::from_array(*v)),
            Self::Quat(v) => FieldValue::Quat(Quat::from_array(*v)),
            Self::Enum { variant, .. } => FieldValue::String(variant.clone()),
        }
    }

    pub fn try_to_field_value(
        &self,
        enum_variants: &[VariantMeta],
    ) -> Result<FieldValue, AssetError> {
        self.validate_finite()?;
        match self {
            Self::Enum { variant, fields } => {
                let variant_meta = enum_variants
                    .iter()
                    .find(|meta| meta.name == variant.as_str())
                    .ok_or_else(|| AssetError::Inspect {
                        field: variant.clone(),
                        message: format!("unknown enum variant `{variant}`"),
                    })?;
                let mut converted = BTreeMap::new();
                for (name, field_value) in fields {
                    converted.insert(name.clone(), field_value.try_to_field_value(&[])?);
                }
                Ok(FieldValue::Enum {
                    variant: variant_meta.name,
                    fields: converted,
                })
            }
            other => Ok(other.to_field_value()),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentData {
    #[serde(default)]
    pub fields: BTreeMap<String, SerializedFieldValue>,
}

impl ComponentData {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_field(mut self, name: impl Into<String>, value: SerializedFieldValue) -> Self {
        self.fields.insert(name.into(), value);
        self
    }

    pub fn from_inspectable<T: Inspectable>(component: &T) -> Result<Self, AssetError> {
        let mut fields = BTreeMap::new();
        for meta in T::fields() {
            let value = component
                .get_field(meta.name)
                .map_err(|err| AssetError::Inspect {
                    field: meta.name.to_owned(),
                    message: err.to_string(),
                })?;
            let serialized = SerializedFieldValue::try_from_field_value(&value)?;
            fields.insert(meta.name.to_owned(), serialized);
        }
        Ok(Self { fields })
    }

    pub fn apply_to_inspectable<T: Inspectable>(
        &self,
        component: &mut T,
    ) -> Result<(), AssetError> {
        let variants = T::enum_variants();
        for (name, value) in &self.fields {
            let field_value = value.try_to_field_value(variants)?;
            component
                .set_field(name, field_value)
                .map_err(|err| AssetError::Inspect {
                    field: name.clone(),
                    message: err.to_string(),
                })?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityBlueprint {
    pub local_id: LocalId,
    pub name: String,
    #[serde(default)]
    pub parent: Option<LocalId>,
    #[serde(default)]
    pub components: BTreeMap<String, ComponentData>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldOverride {
    pub target: LocalId,
    pub component: String,
    pub field: String,
    pub value: SerializedFieldValue,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabInstance {
    pub instance_id: LocalId,
    pub name: String,
    #[serde(default)]
    pub parent: Option<LocalId>,
    pub prefab: AssetRef,
    #[serde(default)]
    pub overrides: Vec<FieldOverride>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabAsset {
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub entities: Vec<EntityBlueprint>,
    #[serde(default)]
    pub nested_prefabs: Vec<PrefabInstance>,
}

impl Asset for PrefabAsset {
    const TYPE_NAME: &'static str = "PrefabAsset";
    const KIND: AssetKind = AssetKind::Prefab;
}

impl FallbackAsset for PrefabAsset {
    fn fallback() -> Self {
        Self::new("<fallback>")
    }
}

impl PrefabAsset {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            version: PREFAB_SCHEMA_VERSION,
            name: name.into(),
            entities: Vec::new(),
            nested_prefabs: Vec::new(),
        }
    }

    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    pub fn from_ron_str(path: &str, text: &str) -> Result<Self, AssetError> {
        let parsed: Self = ron::from_str(text).map_err(|err| AssetError::Deserialize {
            path: path.to_owned(),
            message: err.to_string(),
        })?;
        if parsed.version != PREFAB_SCHEMA_VERSION {
            return Err(AssetError::UnsupportedSchemaVersion {
                kind: "prefab",
                expected: PREFAB_SCHEMA_VERSION,
                found: parsed.version,
            });
        }
        Ok(parsed)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PrefabAssetLoader;

impl AssetLoader<PrefabAsset> for PrefabAssetLoader {
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<PrefabAsset, AssetError> {
        let text = std::str::from_utf8(bytes).map_err(|err| AssetError::Deserialize {
            path: meta.source_path.clone(),
            message: format!("invalid UTF-8 in prefab: {err}"),
        })?;
        PrefabAsset::from_ron_str(&meta.source_path, text)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SceneAsset {
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub entities: Vec<EntityBlueprint>,
    #[serde(default)]
    pub prefab_instances: Vec<PrefabInstance>,
}

impl Asset for SceneAsset {
    const TYPE_NAME: &'static str = "SceneAsset";
    const KIND: AssetKind = AssetKind::Scene;
}

impl FallbackAsset for SceneAsset {
    fn fallback() -> Self {
        Self::new("<fallback>")
    }
}

impl SceneAsset {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            version: SCENE_SCHEMA_VERSION,
            name: name.into(),
            entities: Vec::new(),
            prefab_instances: Vec::new(),
        }
    }

    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    pub fn from_ron_str(path: &str, text: &str) -> Result<Self, AssetError> {
        let parsed: Self = ron::from_str(text).map_err(|err| AssetError::Deserialize {
            path: path.to_owned(),
            message: err.to_string(),
        })?;
        if parsed.version != SCENE_SCHEMA_VERSION {
            return Err(AssetError::UnsupportedSchemaVersion {
                kind: "scene",
                expected: SCENE_SCHEMA_VERSION,
                found: parsed.version,
            });
        }
        Ok(parsed)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SceneAssetLoader;

impl AssetLoader<SceneAsset> for SceneAssetLoader {
    fn load(&self, bytes: &[u8], meta: &AssetMeta) -> Result<SceneAsset, AssetError> {
        let text = std::str::from_utf8(bytes).map_err(|err| AssetError::Deserialize {
            path: meta.source_path.clone(),
            message: format!("invalid UTF-8 in scene: {err}"),
        })?;
        SceneAsset::from_ron_str(&meta.source_path, text)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedEntity {
    pub id_path: Vec<LocalId>,
    pub name: String,
    pub parent_index: Option<usize>,
    pub components: BTreeMap<String, ComponentData>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedScene {
    pub name: String,
    pub entities: Vec<ResolvedEntity>,
    pub warnings: Vec<ValidationIssue>,
}

pub trait PrefabResolver {
    fn resolve_prefab(
        &mut self,
        reference: &AssetRef,
    ) -> Result<(AssetUid, String, PrefabAsset), AssetError>;
}

pub fn resolve_scene<R: PrefabResolver>(
    scene: &SceneAsset,
    resolver: &mut R,
    mode: ValidationMode,
) -> Result<ResolvedScene, AssetError> {
    let mut entities = Vec::new();
    let mut warnings = Vec::new();
    let mut root_local_to_index = BTreeMap::new();

    for bp in &scene.entities {
        let idx = entities.len();
        root_local_to_index.insert(bp.local_id, idx);
        entities.push(ResolvedEntity {
            id_path: vec![bp.local_id],
            name: bp.name.clone(),
            parent_index: None,
            components: bp.components.clone(),
        });
    }
    for (idx, bp) in scene.entities.iter().enumerate() {
        if let Some(parent_local) = bp.parent {
            entities[idx].parent_index = root_local_to_index.get(&parent_local).copied();
        }
    }

    for instance in &scene.prefab_instances {
        let host_parent = instance
            .parent
            .and_then(|pid| root_local_to_index.get(&pid).copied());
        let mut active_stack = BTreeSet::new();
        let mut active_chain = Vec::new();
        expand_prefab_instance(
            instance,
            &[instance.instance_id],
            host_parent,
            resolver,
            mode,
            &mut active_stack,
            &mut active_chain,
            &mut entities,
            &mut warnings,
        )?;
    }

    Ok(ResolvedScene {
        name: scene.name.clone(),
        entities,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_prefab_instance<R: PrefabResolver>(
    instance: &PrefabInstance,
    prefix_path: &[LocalId],
    host_parent: Option<usize>,
    resolver: &mut R,
    mode: ValidationMode,
    active_stack: &mut BTreeSet<AssetUid>,
    active_chain: &mut Vec<String>,
    out_entities: &mut Vec<ResolvedEntity>,
    warnings: &mut Vec<ValidationIssue>,
) -> Result<(), AssetError> {
    let (prefab_uid, prefab_path, prefab) = resolver.resolve_prefab(&instance.prefab)?;
    if !active_stack.insert(prefab_uid) {
        let mut chain = active_chain.clone();
        chain.push(prefab_path);
        return Err(AssetError::PrefabCycle { chain });
    }
    active_chain.push(prefab_path.clone());

    let start_index = out_entities.len();
    let mut local_to_index = BTreeMap::new();

    for bp in &prefab.entities {
        let idx = out_entities.len();
        local_to_index.insert(bp.local_id, idx);
        let mut id_path = prefix_path.to_vec();
        id_path.push(bp.local_id);
        out_entities.push(ResolvedEntity {
            id_path,
            name: bp.name.clone(),
            parent_index: None,
            components: bp.components.clone(),
        });
    }

    for (offset, bp) in prefab.entities.iter().enumerate() {
        let idx = start_index + offset;
        out_entities[idx].parent_index = match bp.parent {
            Some(parent_local) => local_to_index.get(&parent_local).copied().or(host_parent),
            None => host_parent,
        };
    }

    for nested in &prefab.nested_prefabs {
        let nested_parent = nested
            .parent
            .and_then(|pid| local_to_index.get(&pid).copied())
            .or(host_parent);
        let mut nested_prefix = prefix_path.to_vec();
        nested_prefix.push(nested.instance_id);
        expand_prefab_instance(
            nested,
            &nested_prefix,
            nested_parent,
            resolver,
            mode,
            active_stack,
            active_chain,
            out_entities,
            warnings,
        )?;
    }

    for ov in &instance.overrides {
        let target_idx = local_to_index.get(&ov.target).copied().or_else(|| {
            (start_index..out_entities.len())
                .find(|&idx| out_entities[idx].id_path.last() == Some(&ov.target))
        });

        let Some(entity_idx) = target_idx else {
            match mode {
                ValidationMode::ShipCook => {
                    active_stack.remove(&prefab_uid);
                    active_chain.pop();
                    return Err(AssetError::UnknownOverrideTarget {
                        local_id: ov.target.0,
                        component: ov.component.clone(),
                    });
                }
                ValidationMode::Dev => {
                    warnings.push(ValidationIssue {
                        severity: ValidationSeverity::Warning,
                        uid: Some(prefab_uid),
                        path: prefab_path.clone(),
                        message: format!(
                            "orphan override target local_id {} for component `{}` ignored",
                            ov.target.0, ov.component
                        ),
                    });
                    continue;
                }
            }
        };

        let comp_entry = out_entities[entity_idx]
            .components
            .entry(ov.component.clone())
            .or_default();
        comp_entry.fields.insert(ov.field.clone(), ov.value.clone());
    }

    active_stack.remove(&prefab_uid);
    active_chain.pop();
    Ok(())
}

type ComponentSpawner =
    Box<dyn Fn(&mut World, Entity, &ComponentData) -> Result<(), AssetError> + Send + Sync>;

#[derive(Default)]
pub struct ComponentRegistry {
    spawners: BTreeMap<String, ComponentSpawner>,
}

impl std::fmt::Debug for ComponentRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComponentRegistry")
            .field("registered", &self.spawners.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ComponentRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<T>(&mut self)
    where
        T: Default + Inspectable + Send + Sync + 'static,
    {
        self.register_named::<T>(T::type_name());
    }

    pub fn register_named<T>(&mut self, name: impl Into<String>)
    where
        T: Default + Inspectable + Send + Sync + 'static,
    {
        let spawner: ComponentSpawner = Box::new(|world, entity, data| {
            let mut component = T::default();
            data.apply_to_inspectable(&mut component)?;
            world
                .insert_one(entity, component)
                .map_err(|err| AssetError::Inspect {
                    field: T::type_name().to_owned(),
                    message: err.to_string(),
                })
        });
        self.spawners.insert(name.into(), spawner);
    }

    pub fn spawn_scene(
        &self,
        world: &mut World,
        resolved: &ResolvedScene,
    ) -> Result<Vec<Entity>, AssetError> {
        let mut spawned = Vec::with_capacity(resolved.entities.len());
        for entity_data in &resolved.entities {
            let entity = world.spawn(());
            for (comp_name, comp_data) in &entity_data.components {
                if let Some(spawner) = self.spawners.get(comp_name) {
                    spawner(world, entity, comp_data)?;
                }
            }
            spawned.push(entity);
        }

        for (idx, entity_data) in resolved.entities.iter().enumerate() {
            if let Some(parent_idx) = entity_data.parent_index {
                let child = spawned[idx];
                let parent = spawned[parent_idx];
                set_parent(world, child, parent, None).map_err(|err| AssetError::Inspect {
                    field: String::from("parent"),
                    message: err.to_string(),
                })?;
            }
        }

        Ok(spawned)
    }
}
