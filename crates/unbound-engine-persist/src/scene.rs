//! 版本化 Scene / Prefab RON Schema、层级校验、预制体实例化覆盖合并与 RON 文档迁移器。
//!
//! 本模块为 E2 可视化内容生产流与编辑器提供纯 CPU 确定性数据基座：
//! - 所有容器均采用 `BTreeMap` / `BTreeSet`，严禁 `HashMap` / `HashSet`，确保跨平台逐字节往返稳定；
//! - 所有结构体标注 `#[serde(deny_unknown_fields)]`，配合 [`crate::diagnostics`] 输出带行列号、
//!   字段路径与可执行修复建议的结构化诊断报告；
//! - 支持层级父子引用、预制体嵌套实例化与字段级覆盖合并（[`ComponentOverride`] / [`NodeOverride`]）；
//! - 复用 [`MigrationRegistry`] 提供版本化 RON 文档链式迁移与 dry-run 预演（[`RonDocumentMigrator`]）。

use std::collections::{BTreeMap, BTreeSet};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use unbound_engine_core::{Quat, Transform, Vec3};

use crate::canonical_ron::{
    CanonicalRonDocument, to_canonical_ron, verify_ron_roundtrip_stability,
};
use crate::diagnostics::{
    RonDiagnostic, RonDiagnosticReport, diagnose_persist_error, locate_token_in_ron,
    parse_ron_diagnosed,
};
use crate::envelope::PayloadEncoding;
use crate::error::PersistResult;
use crate::id::PersistentId;
use crate::save::{MigrationRegistry, MigrationReport, SchemaMigrator};

/// 当前受支持的 [`SceneDocument`] Schema 版本号。
pub const SCENE_SCHEMA_VERSION: u32 = 1;

/// 当前受支持的 [`PrefabTemplate`] Schema 版本号。
pub const PREFAB_SCHEMA_VERSION: u32 = 1;

/// 预制体嵌套继承允许的最大深度，防止恶意或循环模板导致栈溢出。
pub const MAX_PREFAB_INHERITANCE_DEPTH: usize = 32;

const MIN_QUAT_NORM_SQ: f32 = 1e-8;

/// 面向 RON 持久化的三维局部变换（平移、四元数旋转 `[x, y, z, w]`、缩放）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SceneTransform {
    /// 局部空间平移坐标 `[x, y, z]`。
    pub translation: [f32; 3],
    /// 局部空间旋转四元数 `[x, y, z, w]`。
    pub rotation: [f32; 4],
    /// 局部空间缩放系数 `[x, y, z]`。
    pub scale: [f32; 3],
}

impl SceneTransform {
    /// 单位变换（零平移、单位四元数、一倍缩放）。
    pub const IDENTITY: Self = Self {
        translation: [0.0, 0.0, 0.0],
        rotation: [0.0, 0.0, 0.0, 1.0],
        scale: [1.0, 1.0, 1.0],
    };

    /// 以指定平移坐标构造纯平移变换。
    #[must_use]
    pub const fn from_translation(translation: [f32; 3]) -> Self {
        Self {
            translation,
            rotation: [0.0, 0.0, 0.0, 1.0],
            scale: [1.0, 1.0, 1.0],
        }
    }

    /// 从 L0 `unbound_engine_core::Transform` 转换为可持久化 [`SceneTransform`]。
    #[must_use]
    pub fn from_core(transform: Transform) -> Self {
        Self {
            translation: transform.translation.to_array(),
            rotation: transform.rotation.to_array(),
            scale: transform.scale.to_array(),
        }
    }

    /// 转换为 L0 `unbound_engine_core::Transform`（旋转自动归一化）。
    #[must_use]
    pub fn to_core(self) -> Transform {
        let raw_quat = Quat::from_array(self.rotation);
        let rotation = if raw_quat.length_squared() >= MIN_QUAT_NORM_SQ {
            raw_quat.normalize()
        } else {
            Quat::IDENTITY
        };
        Transform {
            translation: Vec3::from_array(self.translation),
            rotation,
            scale: Vec3::from_array(self.scale),
        }
    }

    /// 判断所有浮点分量均为有限数。
    #[must_use]
    pub fn is_finite(self) -> bool {
        self.translation.iter().all(|v| v.is_finite())
            && self.rotation.iter().all(|v| v.is_finite())
            && self.scale.iter().all(|v| v.is_finite())
    }

    /// 判断四元数长度平方大于阈值（非退化零四元数）。
    #[must_use]
    pub fn has_valid_rotation(self) -> bool {
        let [x, y, z, w] = self.rotation;
        let norm_sq = x * x + y * y + z * z + w * w;
        norm_sq.is_finite() && norm_sq >= MIN_QUAT_NORM_SQ
    }

    fn validate(
        self,
        context: &str,
        field_path: &str,
        source_ron: Option<&str>,
        report: &mut RonDiagnosticReport,
    ) {
        if !self.is_finite() {
            let mut diag = RonDiagnostic::error(
                "SCENE_NON_FINITE_TRANSFORM",
                context,
                "transform contains non-finite float component (NaN or Inf)",
                "Replace non-finite translation/rotation/scale values with finite decimal numbers.",
            )
            .with_field_path(field_path);
            if let Some(src) = source_ron
                && let Some(loc) = locate_token_in_ron(src, "transform")
            {
                diag = diag.with_location(loc);
            }
            report.push(diag);
            return;
        }
        if !self.has_valid_rotation() {
            report.push(
                RonDiagnostic::error(
                    "SCENE_DEGENERATE_ROTATION",
                    context,
                    "transform rotation quaternion has near-zero length",
                    "Use a normalized quaternion such as (0.0, 0.0, 0.0, 1.0) for identity rotation.",
                )
                .with_field_path(format!("{field_path}.rotation")),
            );
        }
    }
}

impl Default for SceneTransform {
    fn default() -> Self {
        Self::IDENTITY
    }
}

/// 强类型、确定性的组件字段值枚举，支持标量、向量、列表与按键有序的映射。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PropertyValue {
    /// 布尔值。
    Bool(bool),
    /// 有符号 64 位整数。
    Int(i64),
    /// 无符号 64 位整数。
    Uint(u64),
    /// 双精度有限浮点数。
    Float(f64),
    /// UTF-8 字符串。
    String(String),
    /// 二维有限向量。
    Vec2([f32; 2]),
    /// 三维有限向量。
    Vec3([f32; 3]),
    /// 四维有限向量或 RGBA 颜色。
    Vec4([f32; 4]),
    /// 有序值列表。
    List(Vec<PropertyValue>),
    /// 按键字典序排列的嵌套键值映射。
    Map(BTreeMap<String, PropertyValue>),
}

impl PropertyValue {
    /// 递归校验当前字段值不包含任何 `NaN` / `±Inf` 非有限浮点。
    pub fn validate_finite(
        &self,
        context: &str,
        field_path: &str,
        report: &mut RonDiagnosticReport,
    ) {
        match self {
            Self::Bool(_) | Self::Int(_) | Self::Uint(_) | Self::String(_) => {}
            Self::Float(v) => {
                if !v.is_finite() {
                    report.push(
                        RonDiagnostic::error(
                            "SCENE_NON_FINITE_PROPERTY",
                            context,
                            format!("property value `{v}` is not a finite float"),
                            "Replace NaN/Inf with a finite floating-point number.",
                        )
                        .with_field_path(field_path),
                    );
                }
            }
            Self::Vec2(arr) => {
                if !arr.iter().all(|v| v.is_finite()) {
                    report.push(
                        RonDiagnostic::error(
                            "SCENE_NON_FINITE_PROPERTY",
                            context,
                            "Vec2 property contains non-finite float component",
                            "Replace NaN/Inf vector elements with finite numbers.",
                        )
                        .with_field_path(field_path),
                    );
                }
            }
            Self::Vec3(arr) => {
                if !arr.iter().all(|v| v.is_finite()) {
                    report.push(
                        RonDiagnostic::error(
                            "SCENE_NON_FINITE_PROPERTY",
                            context,
                            "Vec3 property contains non-finite float component",
                            "Replace NaN/Inf vector elements with finite numbers.",
                        )
                        .with_field_path(field_path),
                    );
                }
            }
            Self::Vec4(arr) => {
                if !arr.iter().all(|v| v.is_finite()) {
                    report.push(
                        RonDiagnostic::error(
                            "SCENE_NON_FINITE_PROPERTY",
                            context,
                            "Vec4 property contains non-finite float component",
                            "Replace NaN/Inf vector elements with finite numbers.",
                        )
                        .with_field_path(field_path),
                    );
                }
            }
            Self::List(items) => {
                for (idx, item) in items.iter().enumerate() {
                    item.validate_finite(context, &format!("{field_path}[{idx}]"), report);
                }
            }
            Self::Map(entries) => {
                for (k, v) in entries {
                    v.validate_finite(context, &format!("{field_path}[\"{k}\"]"), report);
                }
            }
        }
    }
}

/// 单个通用组件的键值对数据载荷（按键字典序确定性排列）。
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentData {
    /// 组件字段映射表。
    pub fields: BTreeMap<String, PropertyValue>,
}

impl ComponentData {
    /// 创建空组件载荷。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 链式写入指定字段值。
    #[must_use]
    pub fn with_field(mut self, key: impl Into<String>, value: PropertyValue) -> Self {
        self.fields.insert(key.into(), value);
        self
    }

    /// 按字段名读取值。
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&PropertyValue> {
        self.fields.get(key)
    }

    fn validate(&self, context: &str, field_path: &str, report: &mut RonDiagnosticReport) {
        for (key, value) in &self.fields {
            if key.trim().is_empty() {
                report.push(
                    RonDiagnostic::error(
                        "SCENE_EMPTY_FIELD_KEY",
                        context,
                        "component field key must not be empty",
                        "Provide a non-empty identifier for every component field.",
                    )
                    .with_field_path(field_path),
                );
                continue;
            }
            value.validate_finite(context, &format!("{field_path}.fields[\"{key}\"]"), report);
        }
    }
}

/// 预制体实例化时的单字段覆盖指令。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FieldOverride {
    /// 覆写或新增目标字段的值。
    Set(PropertyValue),
    /// 从继承的组件中显式移除该字段。
    Remove,
}

/// 预制体实例化时的组件级覆盖指令。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ComponentOverride {
    /// 整体替换或新增组件。
    Replace(ComponentData),
    /// 仅对指定字段执行增量覆写或删除，未提及字段保持模板原值。
    Patch(BTreeMap<String, FieldOverride>),
    /// 从实例中显式移除该继承组件。
    Remove,
}

impl ComponentOverride {
    fn validate(&self, context: &str, field_path: &str, report: &mut RonDiagnosticReport) {
        match self {
            Self::Replace(data) => data.validate(context, field_path, report),
            Self::Patch(fields) => {
                for (key, ov) in fields {
                    if key.trim().is_empty() {
                        report.push(
                            RonDiagnostic::error(
                                "PREFAB_EMPTY_OVERRIDE_KEY",
                                context,
                                "override field key must not be empty",
                                "Specify a valid non-empty field name inside Patch(...).",
                            )
                            .with_field_path(field_path),
                        );
                        continue;
                    }
                    if let FieldOverride::Set(val) = ov {
                        val.validate_finite(context, &format!("{field_path}[\"{key}\"]"), report);
                    }
                }
            }
            Self::Remove => {}
        }
    }
}

/// 针对预制体内部命名子节点的局部覆盖指令。
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeOverride {
    /// 可选覆写子节点显示名称。
    pub name: Option<String>,
    /// 可选覆写子节点启用状态。
    pub enabled: Option<bool>,
    /// 可选覆写子节点局部变换。
    pub transform: Option<SceneTransform>,
    /// 向子节点追加的标签集合。
    pub add_tags: BTreeSet<String>,
    /// 从子节点移除的标签集合。
    pub remove_tags: BTreeSet<String>,
    /// 针对子节点组件的覆写指令表。
    pub components: BTreeMap<String, ComponentOverride>,
}

impl NodeOverride {
    fn validate(
        &self,
        context: &str,
        field_path: &str,
        source_ron: Option<&str>,
        report: &mut RonDiagnosticReport,
    ) {
        if let Some(tf) = self.transform {
            tf.validate(
                context,
                &format!("{field_path}.transform"),
                source_ron,
                report,
            );
        }
        for (comp_name, ov) in &self.components {
            if comp_name.trim().is_empty() {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_EMPTY_COMPONENT_KEY",
                        context,
                        "component override key must not be empty",
                        "Use a non-empty component name in child_overrides.components.",
                    )
                    .with_field_path(format!("{field_path}.components")),
                );
                continue;
            }
            ov.validate(
                context,
                &format!("{field_path}.components[\"{comp_name}\"]"),
                report,
            );
        }
    }
}

/// 场景节点对预制体模板的实例化引用与覆盖描述。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabInstance {
    /// 引用的 [`PrefabTemplate::id`]。
    pub template_id: String,
    /// 针对预制体根节点的组件覆盖表。
    pub overrides: BTreeMap<String, ComponentOverride>,
    /// 针对预制体内部子节点的局部覆盖表（键为模板内子节点 `id`）。
    pub child_overrides: BTreeMap<String, NodeOverride>,
}

impl PrefabInstance {
    /// 以指定预制体模板 ID 构造无覆盖的默认实例引用。
    #[must_use]
    pub fn new(template_id: impl Into<String>) -> Self {
        Self {
            template_id: template_id.into(),
            overrides: BTreeMap::new(),
            child_overrides: BTreeMap::new(),
        }
    }
}

/// 场景或预制体中的单个层级节点描述。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SceneNode {
    /// 文档内唯一稳定节点标识（必须与所属 `nodes` 映射表的键一致）。
    pub id: String,
    /// 可选跨会话持久化实体标识，用于与运行时存档 `SaveData` 绑定。
    pub persistent_id: Option<PersistentId>,
    /// 人类可读节点显示名称。
    pub name: String,
    /// 可选父节点 `id`（`None` 表示根节点）。
    pub parent: Option<String>,
    /// 节点初始启用状态。
    pub enabled: bool,
    /// 局部空间仿射变换。
    pub transform: SceneTransform,
    /// 有序标签集合。
    pub tags: BTreeSet<String>,
    /// 可选预制体实例化引用与字段覆盖。
    pub prefab: Option<PrefabInstance>,
    /// 直接挂载在该节点上的本地组件映射表。
    pub components: BTreeMap<String, ComponentData>,
}

impl SceneNode {
    /// 构造一个新的基础场景节点（启用状态、单位变换、无父节点）。
    #[must_use]
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            persistent_id: None,
            name: name.into(),
            parent: None,
            enabled: true,
            transform: SceneTransform::IDENTITY,
            tags: BTreeSet::new(),
            prefab: None,
            components: BTreeMap::new(),
        }
    }
}

/// 版本化可复用预制体模板（`.prefab.ron`），支持单节点或多节点层级子树与嵌套预制体。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabTemplate {
    /// 预制体 Schema 版本号（当前为 [`PREFAB_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 预制体全局唯一模板 ID（如 `"prefabs/actors/guard"`）。
    pub id: String,
    /// 人类可读预制体名称。
    pub name: String,
    /// 预制体根节点 ID（必须存在于 `nodes` 中且 `parent == None`）。
    pub root_node_id: String,
    /// 预制体包含的全部节点表（按节点 ID 字典序排列）。
    pub nodes: BTreeMap<String, SceneNode>,
    /// 扩展只读元数据键值表。
    pub metadata: BTreeMap<String, String>,
}

impl PrefabTemplate {
    /// 序列化为跨平台逐字节确定的规范化 RON 文档。
    ///
    /// # Errors
    ///
    /// 当编码失败或包含非有限浮点时返回 [`crate::error::PersistError`]。
    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    /// 校验 `encode -> decode -> re-encode -> re-decode` 往返字节稳定性。
    ///
    /// # Errors
    ///
    /// 当任一往返步骤失败或摘要漂移时返回 [`crate::error::PersistError`]。
    pub fn verify_roundtrip(&self, context: &str) -> PersistResult<CanonicalRonDocument> {
        verify_ron_roundtrip_stability(self, context)
    }

    /// 从 RON 字符串解析并校验预制体模板；失败时返回带行列号与修复建议的 [`RonDiagnosticReport`]。
    ///
    /// # Errors
    ///
    /// 当 RON 语法非法或语义校验失败时返回结构化诊断报告。
    pub fn from_ron_str(
        input: &str,
        context: &str,
        library: Option<&PrefabLibrary>,
    ) -> Result<Self, RonDiagnosticReport> {
        let template: Self = parse_ron_diagnosed(input, context)?;
        let report = template.validate(context, Some(input), library);
        if report.has_errors() {
            Err(report)
        } else {
            Ok(template)
        }
    }

    /// 校验预制体模板版本号、根节点合法性、层级无环性、数值有限性与外部预制体引用。
    #[must_use]
    pub fn validate(
        &self,
        context: &str,
        source_ron: Option<&str>,
        library: Option<&PrefabLibrary>,
    ) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();

        validate_schema_version(
            self.schema_version,
            PREFAB_SCHEMA_VERSION,
            "PREFAB",
            context,
            source_ron,
            &mut report,
        );

        if self.id.trim().is_empty() {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_EMPTY_ID",
                    context,
                    "prefab template `id` must not be empty",
                    "Assign a stable non-empty template identifier such as \"prefabs/prop_crate\".",
                )
                .with_field_path("id"),
            );
        }

        if self.root_node_id.trim().is_empty() {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_EMPTY_ROOT",
                    context,
                    "prefab `root_node_id` must not be empty",
                    "Set `root_node_id` to the key of the root node inside `nodes`.",
                )
                .with_field_path("root_node_id"),
            );
        } else if let Some(root) = self.nodes.get(&self.root_node_id) {
            if let Some(parent_id) = &root.parent {
                report.push(
                    RonDiagnostic::error(
                        "PREFAB_ROOT_HAS_PARENT",
                        context,
                        format!(
                            "prefab root node `{}` must not declare parent `{parent_id}`",
                            self.root_node_id
                        ),
                        "Set `parent: None` on the prefab root node.",
                    )
                    .with_field_path(format!("nodes[\"{}\"].parent", self.root_node_id)),
                );
            }
        } else {
            let mut diag = RonDiagnostic::error(
                "PREFAB_MISSING_ROOT_NODE",
                context,
                format!(
                    "prefab `root_node_id` references unknown node `{}`",
                    self.root_node_id
                ),
                format!(
                    "Add node `{}` to `nodes` or update `root_node_id` to an existing node key.",
                    self.root_node_id
                ),
            )
            .with_field_path("root_node_id");
            if let Some(src) = source_ron
                && let Some(loc) = locate_token_in_ron(src, &format!("\"{}\"", self.root_node_id))
            {
                diag = diag.with_location(loc);
            }
            report.push(diag);
        }

        validate_node_graph(&self.nodes, context, source_ron, library, &mut report);

        // 预制体内除根节点外，所有节点都应挂接在根节点子树下，避免出现孤立多根。
        if self.nodes.contains_key(&self.root_node_id) {
            for (key, node) in &self.nodes {
                if key != &self.root_node_id && node.parent.is_none() {
                    report.push(
                        RonDiagnostic::error(
                            "PREFAB_ORPHAN_NODE",
                            context,
                            format!(
                                "non-root prefab node `{key}` has `parent: None` (expected attachment under `{}`)",
                                self.root_node_id
                            ),
                            format!(
                                "Set `parent: Some(\"{}\")` or another ancestor inside this prefab.",
                                self.root_node_id
                            ),
                        )
                        .with_field_path(format!("nodes[\"{key}\"].parent")),
                    );
                }
            }
        }

        report
    }
}

/// 确定性预制体模板注册库（基于 `BTreeMap`），用于场景校验、嵌套环检测与实例化展开。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct PrefabLibrary {
    templates: BTreeMap<String, PrefabTemplate>,
}

impl PrefabLibrary {
    /// 创建空预制体库。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册或更新一个预制体模板（按 `template.id` 索引）。
    pub fn insert(&mut self, template: PrefabTemplate) -> Option<PrefabTemplate> {
        self.templates.insert(template.id.clone(), template)
    }

    /// 按模板 ID 查询只读引用。
    #[must_use]
    pub fn get(&self, template_id: &str) -> Option<&PrefabTemplate> {
        self.templates.get(template_id)
    }

    /// 判断库中是否包含指定模板 ID。
    #[must_use]
    pub fn contains(&self, template_id: &str) -> bool {
        self.templates.contains_key(template_id)
    }

    /// 返回库中模板数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.templates.len()
    }

    /// 判断库是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
    }

    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, String, PrefabTemplate> {
        self.templates.iter()
    }

    pub fn template_ids(&self) -> impl Iterator<Item = &str> {
        self.templates.keys().map(String::as_str)
    }

    /// 校验库中全部模板及其跨模板引用与嵌套预制体无环性。
    #[must_use]
    pub fn validate(&self, context: &str) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();
        for (id, template) in &self.templates {
            let tpl_ctx = format!("{context}:{id}");
            report.extend(template.validate(&tpl_ctx, None, Some(self)));
            let mut stack = vec![id.clone()];
            detect_prefab_cycles(self, template, &mut stack, &tpl_ctx, &mut report);
        }
        report
    }
}

/// 版本化场景描述文档（`.scene.ron`），支持层级父子引用、预制体实例化与确定性往返。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SceneDocument {
    /// 场景 Schema 版本号（当前为 [`SCENE_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 场景唯一标识符（如 `"levels/arena_01"`）。
    pub scene_id: String,
    /// 场景人类可读名称。
    pub name: String,
    /// 场景内全部节点映射表（按键字典序确定性排列）。
    pub nodes: BTreeMap<String, SceneNode>,
    /// 扩展只读元数据键值表。
    pub metadata: BTreeMap<String, String>,
}

impl SceneDocument {
    /// 构造一个空场景文档（默认使用当前 [`SCENE_SCHEMA_VERSION`]）。
    #[must_use]
    pub fn new(scene_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            schema_version: SCENE_SCHEMA_VERSION,
            scene_id: scene_id.into(),
            name: name.into(),
            nodes: BTreeMap::new(),
            metadata: BTreeMap::new(),
        }
    }

    /// 向场景插入节点（按 `node.id` 索引）。
    pub fn insert_node(&mut self, node: SceneNode) -> Option<SceneNode> {
        self.nodes.insert(node.id.clone(), node)
    }

    /// 编码为跨平台逐字节一致的规范化 RON 文档。
    ///
    /// # Errors
    ///
    /// 当序列化失败或存在非有限浮点时返回 [`crate::error::PersistError`]。
    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    /// 验证 `encode -> decode -> re-encode -> re-decode` 的 RON 文本与 `BLAKE3` 字节稳定性。
    ///
    /// # Errors
    ///
    /// 当任一阶段失败或往返字节漂移时返回 [`crate::error::PersistError`]。
    pub fn verify_roundtrip(&self, context: &str) -> PersistResult<CanonicalRonDocument> {
        verify_ron_roundtrip_stability(self, context)
    }

    /// 仅执行严格 RON 解析（不运行语义校验），出错时返回人类可读 [`RonDiagnosticReport`]。
    ///
    /// # Errors
    ///
    /// 当语法、字段名、类型、嵌套深度或有限浮点校验失败时返回诊断报告。
    pub fn from_ron_str_unchecked(input: &str, context: &str) -> Result<Self, RonDiagnosticReport> {
        parse_ron_diagnosed(input, context)
    }

    /// 解析 RON 场景文档并执行完整语义校验（可选联动 [`PrefabLibrary`] 校验预制体引用）。
    ///
    /// # Errors
    ///
    /// 当解析或语义校验发现任意错误时返回带定位与修复建议的 [`RonDiagnosticReport`]。
    pub fn from_ron_str(
        input: &str,
        context: &str,
        prefabs: Option<&PrefabLibrary>,
    ) -> Result<Self, RonDiagnosticReport> {
        let doc = Self::from_ron_str_unchecked(input, context)?;
        let report = doc.validate(context, Some(input), prefabs);
        if report.has_errors() {
            Err(report)
        } else {
            Ok(doc)
        }
    }

    /// 对内存中的场景文档执行全量语义校验，一次性汇总全部版本号、父子悬空、环路、有限浮点与预制体引用错误。
    #[must_use]
    pub fn validate(
        &self,
        context: &str,
        source_ron: Option<&str>,
        prefabs: Option<&PrefabLibrary>,
    ) -> RonDiagnosticReport {
        let mut report = RonDiagnosticReport::new();

        validate_schema_version(
            self.schema_version,
            SCENE_SCHEMA_VERSION,
            "SCENE",
            context,
            source_ron,
            &mut report,
        );

        if self.scene_id.trim().is_empty() {
            report.push(
                RonDiagnostic::error(
                    "SCENE_EMPTY_ID",
                    context,
                    "`scene_id` must not be empty",
                    "Provide a stable non-empty scene identifier such as \"levels/main\".",
                )
                .with_field_path("scene_id"),
            );
        }

        validate_node_graph(&self.nodes, context, source_ron, prefabs, &mut report);
        report
    }

    /// 计算确定性父先于子（parent-before-child）的拓扑遍历顺序。
    ///
    /// # Errors
    ///
    /// 当场景存在悬空父引用或层级环路时返回 [`RonDiagnosticReport`]。
    pub fn topological_order(&self, context: &str) -> Result<Vec<String>, RonDiagnosticReport> {
        let report = self.validate(context, None, None);
        if report.has_errors() {
            return Err(report);
        }
        Ok(compute_topological_order(&self.nodes))
    }

    /// 展开场景中全部预制体实例（含嵌套预制体与子节点）并按确定性优先级合并字段覆盖，生成 [`ResolvedScene`]。
    ///
    /// 覆盖优先级（由低到高）：
    /// 1. 预制体模板自身组件与属性；
    /// 2. 外层 [`PrefabInstance::overrides`] / [`PrefabInstance::child_overrides`]；
    /// 3. 场景节点本地 [`SceneNode::components`] / `transform` / `tags`。
    ///
    /// # Errors
    ///
    /// 当场景或预制体库校验失败、存在循环预制体或超深嵌套时返回 [`RonDiagnosticReport`]。
    pub fn resolve_with_prefabs(
        &self,
        context: &str,
        prefabs: &PrefabLibrary,
    ) -> Result<ResolvedScene, RonDiagnosticReport> {
        let mut report = prefabs.validate(context);
        report.extend(self.validate(context, None, Some(prefabs)));
        if report.has_errors() {
            return Err(report);
        }

        let order = compute_topological_order(&self.nodes);
        let mut resolved_nodes: BTreeMap<String, ResolvedNode> = BTreeMap::new();
        let mut node_order = Vec::new();

        for node_id in order {
            let Some(node) = self.nodes.get(&node_id) else {
                continue;
            };
            expand_scene_node(
                node,
                node.parent.clone(),
                prefabs,
                0,
                context,
                &mut resolved_nodes,
                &mut node_order,
            )?;
        }

        Ok(ResolvedScene {
            schema_version: self.schema_version,
            scene_id: self.scene_id.clone(),
            name: self.name.clone(),
            node_order,
            nodes: resolved_nodes,
            metadata: self.metadata.clone(),
        })
    }
}

/// 预制体展开与覆盖合并后的扁平确定性节点。
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedNode {
    /// 展开后的唯一节点 ID（预制体子节点采用 `<instance_id>/<child_id>` 确定性命名）。
    pub id: String,
    /// 可选持久化实体标识。
    pub persistent_id: Option<PersistentId>,
    /// 合并后的节点名称。
    pub name: String,
    /// 展开后的父节点 ID。
    pub parent: Option<String>,
    /// 合并后的启用状态。
    pub enabled: bool,
    /// 合并后的局部变换。
    pub transform: SceneTransform,
    /// 合并后的标签集合。
    pub tags: BTreeSet<String>,
    /// 若该节点由预制体实例化生成，记录来源模板 ID。
    pub source_prefab: Option<String>,
    /// 合并全部覆盖后的最终组件表。
    pub components: BTreeMap<String, ComponentData>,
}

/// 预制体实例化与覆盖合并完成后的只读场景快照。
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedScene {
    /// 源场景 Schema 版本号。
    pub schema_version: u32,
    /// 场景唯一标识。
    pub scene_id: String,
    /// 场景名称。
    pub name: String,
    /// 确定性父先于子遍历顺序。
    pub node_order: Vec<String>,
    /// 展开后的全部节点映射表。
    pub nodes: BTreeMap<String, ResolvedNode>,
    /// 场景元数据。
    pub metadata: BTreeMap<String, String>,
}

impl ResolvedScene {
    /// 按节点 ID 查询已展开节点。
    #[must_use]
    pub fn node(&self, id: &str) -> Option<&ResolvedNode> {
        self.nodes.get(id)
    }
}

/// 轻量提取任意 RON 文档中的 `schema_version: u32` 字段（不要求其余字段与最新版结构体一致）。
///
/// 用于在执行版本化链式迁移前先识别文档原始版本号，从而按 `v1 -> v2 -> ...` 顺序升级。
///
/// # Errors
///
/// 当文档缺少 `schema_version` 或值不是合法无符号 32 位整数时返回 [`RonDiagnosticReport`]。
pub fn extract_ron_schema_version(input: &str, context: &str) -> Result<u32, RonDiagnosticReport> {
    let raw = input.as_bytes();
    let mut i = 0_usize;
    let mut line = 1_usize;
    let mut col = 1_usize;

    while i < raw.len() {
        let b = raw[i];

        // 跳过单行与块注释。
        if b == b'/' && i + 1 < raw.len() {
            if raw[i + 1] == b'/' {
                while i < raw.len() && raw[i] != b'\n' {
                    i += 1;
                    col += 1;
                }
                continue;
            }
            if raw[i + 1] == b'*' {
                i += 2;
                col += 2;
                let mut comment_depth = 1_usize;
                while i < raw.len() && comment_depth > 0 {
                    if i + 1 < raw.len() && raw[i] == b'/' && raw[i + 1] == b'*' {
                        comment_depth += 1;
                        i += 2;
                        col += 2;
                    } else if i + 1 < raw.len() && raw[i] == b'*' && raw[i + 1] == b'/' {
                        comment_depth -= 1;
                        i += 2;
                        col += 2;
                    } else {
                        advance_scan_byte(raw[i], &mut i, &mut line, &mut col);
                    }
                }
                continue;
            }
        }

        // 跳过双引号字符串，避免误命中字符串内容中的 schema_version。
        if b == b'"' {
            advance_scan_byte(b, &mut i, &mut line, &mut col);
            while i < raw.len() {
                if raw[i] == b'\\' {
                    advance_scan_byte(raw[i], &mut i, &mut line, &mut col);
                    if i < raw.len() {
                        advance_scan_byte(raw[i], &mut i, &mut line, &mut col);
                    }
                } else if raw[i] == b'"' {
                    advance_scan_byte(raw[i], &mut i, &mut line, &mut col);
                    break;
                } else {
                    advance_scan_byte(raw[i], &mut i, &mut line, &mut col);
                }
            }
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            let token_line = line;
            let token_col = col;
            while i < raw.len() && (raw[i].is_ascii_alphanumeric() || raw[i] == b'_') {
                i += 1;
                col += 1;
            }
            if &input[start..i] == "schema_version" {
                let mut lookahead = i;
                while lookahead < raw.len() && raw[lookahead].is_ascii_whitespace() {
                    lookahead += 1;
                }
                if lookahead < raw.len() && raw[lookahead] == b':' {
                    lookahead += 1;
                    while lookahead < raw.len() && raw[lookahead].is_ascii_whitespace() {
                        lookahead += 1;
                    }
                    let val_start = lookahead;
                    while lookahead < raw.len()
                        && !matches!(
                            raw[lookahead],
                            b',' | b')' | b'}' | b'\n' | b'\r' | b' ' | b'\t'
                        )
                    {
                        lookahead += 1;
                    }
                    let raw_val = &input[val_start..lookahead];
                    return raw_val.parse::<u32>().map_err(|_| {
                        RonDiagnosticReport::single(
                            RonDiagnostic::error(
                                "SCHEMA_VERSION_INVALID",
                                context,
                                format!("invalid `schema_version` value `{raw_val}` (expected positive u32 integer)"),
                                "Set `schema_version` to an unsigned integer such as `1`.",
                            )
                            .with_field_path("schema_version")
                            .with_location(crate::diagnostics::DiagnosticLocation {
                                line: token_line,
                                col: token_col,
                                source_line: input
                                    .lines()
                                    .nth(token_line.saturating_sub(1))
                                    .map(|l| l.trim_end_matches('\r').to_owned()),
                            }),
                        )
                    });
                }
            }
            continue;
        }

        advance_scan_byte(b, &mut i, &mut line, &mut col);
    }

    Err(RonDiagnosticReport::single(
        RonDiagnostic::error(
            "SCHEMA_VERSION_MISSING",
            context,
            "missing required `schema_version` field in RON document",
            "Add `schema_version: 1,` to the root of the RON document.",
        )
        .with_field_path("schema_version"),
    ))
}

/// 面向版本化 RON 文档（`.scene.ron` / `.prefab.ron` 等）的链式迁移执行器。
///
/// 底层直接复用 [`MigrationRegistry`] 与 [`SchemaMigrator`]（`PayloadEncoding::Ron`），
/// 保证版本断层、回退边、循环边、重复注册与未来版本均产生一致的结构化诊断报告。
pub struct RonDocumentMigrator<'a> {
    migrator: SchemaMigrator<'a>,
}

impl<'a> RonDocumentMigrator<'a> {
    /// 绑定迁移注册表与目标 Schema 版本构造 [`RonDocumentMigrator`]。
    #[must_use]
    pub const fn new(registry: &'a MigrationRegistry, target_version: u32) -> Self {
        Self {
            migrator: SchemaMigrator::new(registry, target_version),
        }
    }

    /// 返回目标 Schema 版本号。
    #[must_use]
    pub const fn target_version(&self) -> u32 {
        self.migrator.target_version()
    }

    /// 预演 RON 文档从当前版本到目标版本的链式迁移，不修改输入文本。
    ///
    /// # Errors
    ///
    /// 当版本号缺失、高于目标版本、缺少迁移跳或某步迁移失败时返回 [`RonDiagnosticReport`]。
    pub fn dry_run_document(
        &self,
        input: &str,
        context: &str,
    ) -> Result<MigrationReport, RonDiagnosticReport> {
        let from_version = extract_ron_schema_version(input, context)?;
        self.migrator
            .dry_run_payload(from_version, PayloadEncoding::Ron, input.as_bytes())
            .map_err(|err| {
                RonDiagnosticReport::single(diagnose_persist_error(Some(input), context, &err))
            })
    }

    /// 执行链式迁移并返回升级后的 UTF-8 RON 文本与 [`MigrationReport`]。
    ///
    /// # Errors
    ///
    /// 当版本号无效、迁移链不完整或迁移步骤失败时返回 [`RonDiagnosticReport`]。
    pub fn migrate_ron_text(
        &self,
        input: &str,
        context: &str,
    ) -> Result<(String, MigrationReport), RonDiagnosticReport> {
        let from_version = extract_ron_schema_version(input, context)?;
        let outcome = self
            .migrator
            .migrate_payload(
                from_version,
                PayloadEncoding::Ron,
                input.as_bytes().to_vec(),
            )
            .map_err(|err| {
                RonDiagnosticReport::single(diagnose_persist_error(Some(input), context, &err))
            })?;
        let text = String::from_utf8(outcome.bytes).map_err(|err| {
            RonDiagnosticReport::single(RonDiagnostic::error(
                "MIGRATION_NON_UTF8_OUTPUT",
                context,
                format!("migrated RON payload is not valid UTF-8: {err}"),
                "Ensure every RON migration step encodes valid UTF-8 text.",
            ))
        })?;
        Ok((text, outcome.report))
    }

    /// 执行链式迁移并将升级后的 RON 严格反序列化为目标类型 `T`。
    ///
    /// # Errors
    ///
    /// 当迁移失败或最终 RON 不符合目标 Schema `T` 时返回 [`RonDiagnosticReport`]。
    pub fn migrate_document<T>(
        &self,
        input: &str,
        context: &str,
    ) -> Result<(T, MigrationReport), RonDiagnosticReport>
    where
        T: Serialize + DeserializeOwned,
    {
        let (upgraded_text, report) = self.migrate_ron_text(input, context)?;
        let doc: T = parse_ron_diagnosed(&upgraded_text, context)?;
        Ok((doc, report))
    }
}

fn validate_schema_version(
    found: u32,
    expected: u32,
    prefix: &str,
    context: &str,
    source_ron: Option<&str>,
    report: &mut RonDiagnosticReport,
) {
    if found == expected {
        return;
    }
    let (code, message, suggestion) = if found == 0 {
        (
            format!("{prefix}_INVALID_SCHEMA_VERSION"),
            String::from("`schema_version` must be >= 1 (found 0)"),
            format!("Set `schema_version: {expected}`."),
        )
    } else if found > expected {
        (
            format!("{prefix}_SCHEMA_VERSION_TOO_NEW"),
            format!("schema version {found} is newer than supported version {expected}"),
            format!(
                "Open this document with a newer engine/editor supporting schema v{found}; do not overwrite it."
            ),
        )
    } else {
        (
            format!("{prefix}_SCHEMA_VERSION_OUTDATED"),
            format!("schema version {found} is older than current version {expected}"),
            format!(
                "Run RonDocumentMigrator to migrate this document from v{found} to v{expected} before loading."
            ),
        )
    };
    let mut diag =
        RonDiagnostic::error(code, context, message, suggestion).with_field_path("schema_version");
    if let Some(src) = source_ron
        && let Some(loc) = locate_token_in_ron(src, "schema_version")
    {
        diag = diag.with_location(loc);
    }
    report.push(diag);
}

fn validate_node_graph(
    nodes: &BTreeMap<String, SceneNode>,
    context: &str,
    source_ron: Option<&str>,
    prefabs: Option<&PrefabLibrary>,
    report: &mut RonDiagnosticReport,
) {
    for (key, node) in nodes {
        let base_path = format!("nodes[\"{key}\"]");
        if key.trim().is_empty() {
            report.push(
                RonDiagnostic::error(
                    "SCENE_EMPTY_NODE_ID",
                    context,
                    "node key in `nodes` map must not be empty",
                    "Assign a unique non-empty string key to every node.",
                )
                .with_field_path(&base_path),
            );
        }
        if node.id != *key {
            let mut diag = RonDiagnostic::error(
                "SCENE_NODE_ID_MISMATCH",
                context,
                format!(
                    "node map key `{key}` does not match inner `node.id` `{}`",
                    node.id
                ),
                format!("Update `id` to `\"{key}\"` or rename the map entry key to match."),
            )
            .with_field_path(format!("{base_path}.id"));
            if let Some(src) = source_ron
                && let Some(loc) = locate_token_in_ron(src, &format!("\"{}\"", node.id))
            {
                diag = diag.with_location(loc);
            }
            report.push(diag);
        }

        if let Some(parent_id) = &node.parent {
            if parent_id == key {
                let mut diag = RonDiagnostic::error(
                    "SCENE_SELF_PARENT",
                    context,
                    format!("node `{key}` cannot reference itself as its own parent"),
                    "Set `parent: None` for a root node or reference a different ancestor node id.",
                )
                .with_field_path(format!("{base_path}.parent"));
                if let Some(src) = source_ron
                    && let Some(loc) = locate_token_in_ron(src, &format!("Some(\"{parent_id}\")"))
                {
                    diag = diag.with_location(loc);
                }
                report.push(diag);
            } else if !nodes.contains_key(parent_id) {
                let mut diag = RonDiagnostic::error(
                    "SCENE_DANGLING_PARENT",
                    context,
                    format!("node `{key}` references missing parent node `{parent_id}`"),
                    format!(
                        "Add node `{parent_id}` to `nodes`, fix the parent id typo, or set `parent: None`."
                    ),
                )
                .with_field_path(format!("{base_path}.parent"));
                if let Some(src) = source_ron
                    && let Some(loc) = locate_token_in_ron(src, &format!("\"{parent_id}\""))
                {
                    diag = diag.with_location(loc);
                }
                report.push(diag);
            }
        }

        node.transform.validate(
            context,
            &format!("{base_path}.transform"),
            source_ron,
            report,
        );

        for (comp_name, comp_data) in &node.components {
            if comp_name.trim().is_empty() {
                report.push(
                    RonDiagnostic::error(
                        "SCENE_EMPTY_COMPONENT_KEY",
                        context,
                        format!("node `{key}` has an empty component name"),
                        "Provide a non-empty component identifier.",
                    )
                    .with_field_path(format!("{base_path}.components")),
                );
                continue;
            }
            comp_data.validate(
                context,
                &format!("{base_path}.components[\"{comp_name}\"]"),
                report,
            );
        }

        if let Some(prefab_inst) = &node.prefab {
            validate_prefab_instance(
                prefab_inst,
                &format!("{base_path}.prefab"),
                context,
                source_ron,
                prefabs,
                report,
            );
        }
    }

    // 检测多节点父子层级环路（如 A -> B -> A）。
    let mut reported_cycle_nodes = BTreeSet::new();
    for start_id in nodes.keys() {
        let mut visited = BTreeSet::new();
        let mut current = start_id.as_str();
        while let Some(node) = nodes.get(current) {
            if !visited.insert(current) {
                if reported_cycle_nodes.insert(current.to_owned()) {
                    report.push(
                        RonDiagnostic::error(
                            "SCENE_HIERARCHY_CYCLE",
                            context,
                            format!("parent hierarchy cycle detected involving node `{current}`"),
                            format!(
                                "Break the cycle by changing `nodes[\"{current}\"].parent` to `None` or an acyclic ancestor."
                            ),
                        )
                        .with_field_path(format!("nodes[\"{current}\"].parent")),
                    );
                }
                break;
            }
            match node.parent.as_deref() {
                Some(parent_id) if parent_id != current => current = parent_id,
                _ => break,
            }
        }
    }
}

fn validate_prefab_instance(
    instance: &PrefabInstance,
    field_path: &str,
    context: &str,
    source_ron: Option<&str>,
    prefabs: Option<&PrefabLibrary>,
    report: &mut RonDiagnosticReport,
) {
    if instance.template_id.trim().is_empty() {
        report.push(
            RonDiagnostic::error(
                "PREFAB_EMPTY_TEMPLATE_ID",
                context,
                "prefab instance `template_id` must not be empty",
                "Specify a valid prefab template id registered in PrefabLibrary.",
            )
            .with_field_path(format!("{field_path}.template_id")),
        );
    }

    for (comp_name, ov) in &instance.overrides {
        if comp_name.trim().is_empty() {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_EMPTY_COMPONENT_KEY",
                    context,
                    "prefab override component name must not be empty",
                    "Use a valid component name in `prefab.overrides`.",
                )
                .with_field_path(format!("{field_path}.overrides")),
            );
            continue;
        }
        ov.validate(
            context,
            &format!("{field_path}.overrides[\"{comp_name}\"]"),
            report,
        );
    }

    for (child_id, child_ov) in &instance.child_overrides {
        child_ov.validate(
            context,
            &format!("{field_path}.child_overrides[\"{child_id}\"]"),
            source_ron,
            report,
        );
    }

    if let Some(lib) = prefabs {
        if let Some(template) = lib.get(&instance.template_id) {
            for child_id in instance.child_overrides.keys() {
                if !template.nodes.contains_key(child_id) || *child_id == template.root_node_id {
                    report.push(
                        RonDiagnostic::error(
                            "PREFAB_UNKNOWN_CHILD_OVERRIDE",
                            context,
                            format!(
                                "child override `{child_id}` does not match any child node in prefab `{}`",
                                instance.template_id
                            ),
                            format!(
                                "Reference an existing non-root node id from prefab `{}` or use `overrides` for the root node.",
                                instance.template_id
                            ),
                        )
                        .with_field_path(format!("{field_path}.child_overrides[\"{child_id}\"]")),
                    );
                }
            }
        } else if !instance.template_id.trim().is_empty() {
            let mut diag = RonDiagnostic::error(
                "PREFAB_MISSING_TEMPLATE",
                context,
                format!(
                    "prefab template `{}` not found in PrefabLibrary",
                    instance.template_id
                ),
                format!(
                    "Register `{}` in PrefabLibrary or fix the `template_id` spelling.",
                    instance.template_id
                ),
            )
            .with_field_path(format!("{field_path}.template_id"));
            if let Some(src) = source_ron
                && let Some(loc) =
                    locate_token_in_ron(src, &format!("\"{}\"", instance.template_id))
            {
                diag = diag.with_location(loc);
            }
            report.push(diag);
        }
    }
}

fn detect_prefab_cycles(
    library: &PrefabLibrary,
    template: &PrefabTemplate,
    stack: &mut Vec<String>,
    context: &str,
    report: &mut RonDiagnosticReport,
) {
    if stack.len() > MAX_PREFAB_INHERITANCE_DEPTH {
        report.push(
            RonDiagnostic::error(
                "PREFAB_MAX_DEPTH_EXCEEDED",
                context,
                format!(
                    "nested prefab inheritance depth exceeds maximum limit ({MAX_PREFAB_INHERITANCE_DEPTH})"
                ),
                "Flatten nested prefab composition to stay within the depth limit.",
            )
            .with_field_path("nodes"),
        );
        return;
    }
    for (node_id, node) in &template.nodes {
        let Some(inst) = &node.prefab else {
            continue;
        };
        if stack.iter().any(|seen| seen == &inst.template_id) {
            report.push(
                RonDiagnostic::error(
                    "PREFAB_CYCLE_DETECTED",
                    context,
                    format!(
                        "cyclic prefab reference detected: {} -> {}",
                        stack.join(" -> "),
                        inst.template_id
                    ),
                    "Remove the circular prefab reference so prefab composition forms a DAG.",
                )
                .with_field_path(format!("nodes[\"{node_id}\"].prefab.template_id")),
            );
            continue;
        }
        if let Some(child_tpl) = library.get(&inst.template_id) {
            stack.push(inst.template_id.clone());
            detect_prefab_cycles(library, child_tpl, stack, context, report);
            let _ = stack.pop();
        }
    }
}

fn compute_topological_order(nodes: &BTreeMap<String, SceneNode>) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::with_capacity(nodes.len());

    fn visit(
        node_id: &str,
        nodes: &BTreeMap<String, SceneNode>,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if visited.contains(node_id) {
            return;
        }
        if let Some(node) = nodes.get(node_id)
            && let Some(parent_id) = &node.parent
            && nodes.contains_key(parent_id)
        {
            visit(parent_id, nodes, visited, order);
        }
        if visited.insert(node_id.to_owned()) {
            order.push(node_id.to_owned());
        }
    }

    for id in nodes.keys() {
        visit(id, nodes, &mut visited, &mut order);
    }
    order
}

fn expand_scene_node(
    node: &SceneNode,
    parent_override: Option<String>,
    prefabs: &PrefabLibrary,
    depth: usize,
    context: &str,
    out_nodes: &mut BTreeMap<String, ResolvedNode>,
    out_order: &mut Vec<String>,
) -> Result<(), RonDiagnosticReport> {
    if depth > MAX_PREFAB_INHERITANCE_DEPTH {
        return Err(RonDiagnosticReport::single(
            RonDiagnostic::error(
                "PREFAB_MAX_DEPTH_EXCEEDED",
                context,
                format!(
                    "prefab expansion depth exceeded limit ({MAX_PREFAB_INHERITANCE_DEPTH}) at node `{}`",
                    node.id
                ),
                "Reduce nested prefab depth or flatten intermediate prefabs.",
            )
            .with_field_path(format!("nodes[\"{}\"].prefab", node.id)),
        ));
    }

    let Some(inst) = &node.prefab else {
        let resolved = ResolvedNode {
            id: node.id.clone(),
            persistent_id: node.persistent_id,
            name: node.name.clone(),
            parent: parent_override,
            enabled: node.enabled,
            transform: node.transform,
            tags: node.tags.clone(),
            source_prefab: None,
            components: node.components.clone(),
        };
        out_order.push(resolved.id.clone());
        out_nodes.insert(resolved.id.clone(), resolved);
        return Ok(());
    };

    let Some(template) = prefabs.get(&inst.template_id) else {
        return Err(RonDiagnosticReport::single(
            RonDiagnostic::error(
                "PREFAB_MISSING_TEMPLATE",
                context,
                format!("prefab template `{}` not found", inst.template_id),
                format!(
                    "Register `{}` in PrefabLibrary before resolving.",
                    inst.template_id
                ),
            )
            .with_field_path(format!("nodes[\"{}\"].prefab.template_id", node.id)),
        ));
    };

    // 先递归展开模板本身（支持嵌套预制体），得到模板基准节点集。
    let tpl_order = compute_topological_order(&template.nodes);
    let mut tpl_resolved: BTreeMap<String, ResolvedNode> = BTreeMap::new();
    let mut tpl_resolved_order = Vec::new();
    for tpl_node_id in tpl_order {
        let Some(tpl_node) = template.nodes.get(&tpl_node_id) else {
            continue;
        };
        expand_scene_node(
            tpl_node,
            tpl_node.parent.clone(),
            prefabs,
            depth + 1,
            context,
            &mut tpl_resolved,
            &mut tpl_resolved_order,
        )?;
    }

    // 合并预制体根节点与当前场景节点的覆盖和本地组件。
    let Some(mut root_resolved) = tpl_resolved.remove(&template.root_node_id) else {
        return Err(RonDiagnosticReport::single(
            RonDiagnostic::error(
                "PREFAB_MISSING_ROOT_NODE",
                context,
                format!(
                    "prefab `{}` missing root node `{}` during resolution",
                    template.id, template.root_node_id
                ),
                "Verify `root_node_id` exists in `PrefabTemplate.nodes`.",
            )
            .with_field_path("root_node_id"),
        ));
    };

    apply_component_overrides(&mut root_resolved.components, &inst.overrides);
    for (comp_name, local_comp) in &node.components {
        merge_local_component(&mut root_resolved.components, comp_name, local_comp);
    }
    root_resolved.id.clone_from(&node.id);
    root_resolved.persistent_id = node.persistent_id.or(root_resolved.persistent_id);
    if !node.name.is_empty() {
        root_resolved.name.clone_from(&node.name);
    }
    root_resolved.parent = parent_override;
    root_resolved.enabled = node.enabled;
    root_resolved.transform = node.transform;
    for tag in &node.tags {
        root_resolved.tags.insert(tag.clone());
    }
    root_resolved.source_prefab = Some(inst.template_id.clone());

    out_order.push(root_resolved.id.clone());
    out_nodes.insert(root_resolved.id.clone(), root_resolved);

    // 实例化预制体子树中的全部子节点，并应用 child_overrides。
    for tpl_child_id in tpl_resolved_order {
        if tpl_child_id == template.root_node_id {
            continue;
        }
        let Some(mut child) = tpl_resolved.remove(&tpl_child_id) else {
            continue;
        };
        let scoped_id = format!("{}/{}", node.id, tpl_child_id);
        let mapped_parent = match child.parent.as_deref() {
            Some(p) if p == template.root_node_id => Some(node.id.clone()),
            Some(p) => Some(format!("{}/{}", node.id, p)),
            None => Some(node.id.clone()),
        };

        if let Some(child_ov) = inst.child_overrides.get(&tpl_child_id) {
            if let Some(name) = &child_ov.name {
                child.name.clone_from(name);
            }
            if let Some(enabled) = child_ov.enabled {
                child.enabled = enabled;
            }
            if let Some(tf) = child_ov.transform {
                child.transform = tf;
            }
            for tag in &child_ov.remove_tags {
                child.tags.remove(tag);
            }
            for tag in &child_ov.add_tags {
                child.tags.insert(tag.clone());
            }
            apply_component_overrides(&mut child.components, &child_ov.components);
        }

        child.id = scoped_id;
        child.parent = mapped_parent;
        if child.source_prefab.is_none() {
            child.source_prefab = Some(inst.template_id.clone());
        }

        out_order.push(child.id.clone());
        out_nodes.insert(child.id.clone(), child);
    }

    Ok(())
}

fn apply_component_overrides(
    target: &mut BTreeMap<String, ComponentData>,
    overrides: &BTreeMap<String, ComponentOverride>,
) {
    for (comp_name, ov) in overrides {
        match ov {
            ComponentOverride::Replace(data) => {
                target.insert(comp_name.clone(), data.clone());
            }
            ComponentOverride::Patch(field_patches) => {
                let entry = target.entry(comp_name.clone()).or_default();
                for (field_key, field_ov) in field_patches {
                    match field_ov {
                        FieldOverride::Set(val) => {
                            entry.fields.insert(field_key.clone(), val.clone());
                        }
                        FieldOverride::Remove => {
                            entry.fields.remove(field_key);
                        }
                    }
                }
            }
            ComponentOverride::Remove => {
                target.remove(comp_name);
            }
        }
    }
}

fn merge_local_component(
    target: &mut BTreeMap<String, ComponentData>,
    comp_name: &str,
    local: &ComponentData,
) {
    let entry = target.entry(comp_name.to_owned()).or_default();
    for (field_key, val) in &local.fields {
        entry.fields.insert(field_key.clone(), val.clone());
    }
}

fn advance_scan_byte(byte: u8, i: &mut usize, line: &mut usize, col: &mut usize) {
    *i += 1;
    if byte == b'\n' {
        *line += 1;
        *col = 1;
    } else {
        *col += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        ComponentData, ComponentOverride, FieldOverride, PrefabInstance, PrefabLibrary,
        PrefabTemplate, PropertyValue, SCENE_SCHEMA_VERSION, SceneDocument, SceneNode,
        SceneTransform, extract_ron_schema_version,
    };

    #[test]
    fn scene_document_canonical_roundtrip_is_deterministic() {
        let mut scene = SceneDocument::new("levels/arena", "Arena");
        let mut root = SceneNode::new("root", "WorldRoot");
        root.tags.insert(String::from("level"));
        root.components.insert(
            String::from("Environment"),
            ComponentData::new().with_field("gravity", PropertyValue::Float(-9.81)),
        );
        scene.insert_node(root);

        let mut child = SceneNode::new("spawn_01", "PlayerSpawn");
        child.parent = Some(String::from("root"));
        child.transform = SceneTransform::from_translation([1.0, 2.0, 3.0]);
        scene.insert_node(child);

        let Ok(doc) = scene.verify_roundtrip("arena.scene.ron") else {
            panic!("scene roundtrip must succeed");
        };
        let Ok(reparsed) = SceneDocument::from_ron_str(doc.as_str(), "arena.scene.ron", None)
        else {
            panic!("reparsed scene must validate");
        };
        assert_eq!(reparsed, scene);
        assert_eq!(
            extract_ron_schema_version(doc.as_str(), "arena.scene.ron").ok(),
            Some(SCENE_SCHEMA_VERSION)
        );
    }

    #[test]
    fn prefab_override_patch_replaces_only_targeted_fields() {
        let mut template = PrefabTemplate {
            schema_version: 1,
            id: String::from("prefabs/guard"),
            name: String::from("Guard"),
            root_node_id: String::from("root"),
            nodes: BTreeMap::new(),
            metadata: BTreeMap::new(),
        };
        let mut tpl_root = SceneNode::new("root", "GuardRoot");
        tpl_root.components.insert(
            String::from("Stats"),
            ComponentData::new()
                .with_field("hp", PropertyValue::Int(100))
                .with_field("speed", PropertyValue::Float(3.5))
                .with_field("temp_flag", PropertyValue::Bool(true)),
        );
        template.nodes.insert(String::from("root"), tpl_root);

        let mut lib = PrefabLibrary::new();
        lib.insert(template);

        let mut scene = SceneDocument::new("levels/outpost", "Outpost");
        let mut guard = SceneNode::new("guard_boss", "GuardBoss");
        let mut instance = PrefabInstance::new("prefabs/guard");
        let mut stats_patch = BTreeMap::new();
        stats_patch.insert(
            String::from("hp"),
            FieldOverride::Set(PropertyValue::Int(250)),
        );
        stats_patch.insert(String::from("temp_flag"), FieldOverride::Remove);
        instance
            .overrides
            .insert(String::from("Stats"), ComponentOverride::Patch(stats_patch));
        guard.prefab = Some(instance);
        scene.insert_node(guard);

        let Ok(resolved) = scene.resolve_with_prefabs("outpost.scene.ron", &lib) else {
            panic!("prefab resolution must succeed");
        };
        let Some(boss) = resolved.node("guard_boss") else {
            panic!("guard_boss missing");
        };
        let Some(stats) = boss.components.get("Stats") else {
            panic!("Stats component missing");
        };
        assert_eq!(stats.get("hp"), Some(&PropertyValue::Int(250)));
        assert_eq!(stats.get("speed"), Some(&PropertyValue::Float(3.5)));
        assert_eq!(stats.get("temp_flag"), None);
    }
}
