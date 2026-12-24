//! RON `.scene.ron` / `.prefab.ron` 序列化、嵌套 Prefab 稀疏覆写与 `Inspectable` 集成。
//!
//! 通过稳定的 [`LocalId`] 与稀疏 [`FieldOverride`] 表支持嵌套 Prefab 实例化与局部字段覆写：
//! 修改基类 Prefab 未覆写字段时，所有实例自动继承新值；已覆写字段保持局部值。
//! 反序列化阶段启用 `#[serde(deny_unknown_fields)]` 与 Schema 版本校验，并在嵌套展开时执行环检测。

use std::collections::{BTreeMap, BTreeSet};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_core::{Entity, FieldValue, Inspectable, Quat, Vec2, Vec3, World, set_parent};

use crate::error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
use crate::handle::{Asset, FallbackAsset};
use crate::loader::AssetLoader;
use crate::meta::AssetMeta;
use crate::uid::{AssetKind, AssetRef, AssetUid};

/// `.scene.ron` 文件当前 Schema 版本号。
pub const SCENE_SCHEMA_VERSION: u32 = 1;

/// `.prefab.ron` 文件当前 Schema 版本号。
pub const PREFAB_SCHEMA_VERSION: u32 = 1;

/// 场景或预制体内部实体的稳定局部标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LocalId(pub u64);

/// 面向 RON 序列化的可检视字段值容器，与 [`unbound_engine_core::FieldValue`] 一一双向对应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SerializedFieldValue {
    /// 布尔值。
    Bool(bool),
    /// 32 位有符号整数。
    I32(i32),
    /// 64 位有符号整数。
    I64(i64),
    /// 32 位无符号整数。
    U32(u32),
    /// 64 位无符号整数。
    U64(u64),
    /// 平台指针宽度无符号整数。
    Usize(usize),
    /// 单精度浮点数。
    F32(f32),
    /// 双精度浮点数。
    F64(f64),
    /// UTF-8 字符串。
    String(String),
    /// 二维向量 `(x, y)`。
    Vec2([f32; 2]),
    /// 三维向量 `(x, y, z)`。
    Vec3([f32; 3]),
    /// 四元数 `(x, y, z, w)`。
    Quat([f32; 4]),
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
        }
    }
}

impl From<FieldValue> for SerializedFieldValue {
    fn from(value: FieldValue) -> Self {
        Self::from(&value)
    }
}

impl SerializedFieldValue {
    /// 转换为 [`unbound_engine_core::FieldValue`]。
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
        }
    }
}

/// 单个组件的确定性序列化字段表（基于 `BTreeMap`）。
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentData {
    /// 按字段名升序排列的字段值表。
    #[serde(default)]
    pub fields: BTreeMap<String, SerializedFieldValue>,
}

impl ComponentData {
    /// 创建空组件数据表。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 链式写入一个字段值。
    #[must_use]
    pub fn with_field(mut self, name: impl Into<String>, value: SerializedFieldValue) -> Self {
        self.fields.insert(name.into(), value);
        self
    }

    /// 通过 `#[derive(Inspectable)]` 静态元数据提取组件的全部字段值。
    pub fn from_inspectable<T: Inspectable>(component: &T) -> Result<Self, AssetError> {
        let mut fields = BTreeMap::new();
        for meta in T::fields() {
            let value = component
                .get_field(meta.name)
                .map_err(|err| AssetError::Inspect {
                    field: meta.name.to_owned(),
                    message: err.to_string(),
                })?;
            fields.insert(meta.name.to_owned(), SerializedFieldValue::from(value));
        }
        Ok(Self { fields })
    }

    /// 将当前字段表应用到实现了 [`Inspectable`] 的组件实例（自动执行只读与范围校验）。
    pub fn apply_to_inspectable<T: Inspectable>(
        &self,
        component: &mut T,
    ) -> Result<(), AssetError> {
        for (name, value) in &self.fields {
            component
                .set_field(name, value.to_field_value())
                .map_err(|err| AssetError::Inspect {
                    field: name.clone(),
                    message: err.to_string(),
                })?;
        }
        Ok(())
    }
}

/// 场景或预制体中的单个实体蓝图。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityBlueprint {
    /// 当前文档内唯一且稳定的局部实体标识。
    pub local_id: LocalId,
    /// 可读实体名称。
    pub name: String,
    /// 可选父实体局部标识。
    #[serde(default)]
    pub parent: Option<LocalId>,
    /// 组件类型名到序列化字段表的确定性映射。
    #[serde(default)]
    pub components: BTreeMap<String, ComponentData>,
}

/// 面向预制体实例的稀疏字段覆写条目。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldOverride {
    /// 目标实体在其所属 Prefab 内的稳定 [`LocalId`]。
    pub target: LocalId,
    /// 目标组件类型名。
    pub component: String,
    /// 目标字段名。
    pub field: String,
    /// 覆写的新值。
    pub value: SerializedFieldValue,
}

/// 场景或父预制体中对子预制体的引用实例与稀疏覆写表。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabInstance {
    /// 本实例在宿主文档内的稳定 [`LocalId`]。
    pub instance_id: LocalId,
    /// 实例可读名称。
    pub name: String,
    /// 可选挂载的宿主父实体 [`LocalId`]。
    #[serde(default)]
    pub parent: Option<LocalId>,
    /// 目标 `.prefab.ron` 资产引用（`AssetUid` + 原路径兜底）。
    pub prefab: AssetRef,
    /// 稀疏字段覆写列表（仅记录与基类 Prefab 差异化的局部字段）。
    #[serde(default)]
    pub overrides: Vec<FieldOverride>,
}

/// `.prefab.ron` 预制体资产（支持嵌套引用其他 `.prefab.ron`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabAsset {
    /// Schema 版本号（必须等于 [`PREFAB_SCHEMA_VERSION`]）。
    pub version: u32,
    /// 预制体名称。
    pub name: String,
    /// 本预制体直接声明的实体蓝图列表。
    #[serde(default)]
    pub entities: Vec<EntityBlueprint>,
    /// 嵌套引用的子预制体实例列表。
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
    /// 构造带默认 Schema 版本号的新预制体。
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            version: PREFAB_SCHEMA_VERSION,
            name: name.into(),
            entities: Vec::new(),
            nested_prefabs: Vec::new(),
        }
    }

    /// 序列化为格式化 RON 文本。
    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    /// 从 RON 文本严格反序列化（拒绝未知字段并校验 Schema 版本）。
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

/// `.prefab.ron` 资产加载器。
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

/// `.scene.ron` 场景资产。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SceneAsset {
    /// Schema 版本号（必须等于 [`SCENE_SCHEMA_VERSION`]）。
    pub version: u32,
    /// 场景名称。
    pub name: String,
    /// 场景直接声明的实体蓝图列表。
    #[serde(default)]
    pub entities: Vec<EntityBlueprint>,
    /// 场景引用的预制体实例与稀疏覆写列表。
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
    /// 构造带默认 Schema 版本号的新场景。
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            version: SCENE_SCHEMA_VERSION,
            name: name.into(),
            entities: Vec::new(),
            prefab_instances: Vec::new(),
        }
    }

    /// 序列化为格式化 RON 文本。
    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    /// 从 RON 文本严格反序列化（拒绝未知字段并校验 Schema 版本）。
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

/// `.scene.ron` 资产加载器。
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

/// 展开所有嵌套 Prefab 并应用稀疏覆写后的扁平实体记录。
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedEntity {
    /// 从外层实例到叶子节点的稳定 [`LocalId`] 路径链路。
    pub id_path: Vec<LocalId>,
    /// 实体名称。
    pub name: String,
    /// 在 [`ResolvedScene::entities`] 中的父实体索引（根节点为 `None`）。
    pub parent_index: Option<usize>,
    /// 应用完所有层级稀疏覆写后的最终组件字段表。
    pub components: BTreeMap<String, ComponentData>,
}

/// 展开完成的可实例化场景快照。
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedScene {
    /// 场景名称。
    pub name: String,
    /// 按确定性顺序展开的全部实体。
    pub entities: Vec<ResolvedEntity>,
    /// 展开过程中产生的可诊断告警（例如 `Dev` 模式下的孤儿 `LocalId` 覆写）。
    pub warnings: Vec<ValidationIssue>,
}

/// 向 [`resolve_scene`] 提供按 [`AssetRef`] 加载 [`PrefabAsset`] 的回调抽象。
pub trait PrefabResolver {
    /// 根据资产引用返回目标预制体的稳定 `(AssetUid, String, PrefabAsset)`。
    fn resolve_prefab(
        &mut self,
        reference: &AssetRef,
    ) -> Result<(AssetUid, String, PrefabAsset), AssetError>;
}

/// 展开场景中的所有直接实体与嵌套 Prefab，并应用稀疏覆写与防环检测。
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

    // 应用当前实例的稀疏覆写表（按 target LocalId 定位子实体，支持定位嵌套子实体叶子 LocalId）。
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

/// 可检视组件反序列化注册表，用于将 [`ResolvedScene`] 实例化到 [`unbound_engine_core::World`]。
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
    /// 创建空组件注册表。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册一个同时实现 `Default + Inspectable + Send + Sync + 'static` 的 ECS 组件类型。
    pub fn register<T>(&mut self)
    where
        T: Default + Inspectable + Send + Sync + 'static,
    {
        self.register_named::<T>(T::type_name());
    }

    /// 使用显式稳定组件名注册 ECS 组件类型（避免跨模块重命名导致 `.scene.ron` 失效）。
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

    /// 按确定性顺序将 [`ResolvedScene`] 实例化到 ECS [`World`] 并重建父子层级。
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
