//! `SceneDocument` ↔ `PrefabLibrary` 结构化 Diff/Patch、无损逆向补丁与预制体基类更新传播引擎。
//!
//! 本模块面向 E2 编辑器实时热编辑与 Undo/Redo 会话，提供纯 CPU 确定性变更管线：
//! - [`ScenePatch::diff`] 计算两个 [`SceneDocument`] 之间的确定性结构化差异（场景元信息、节点增删、
//!   节点属性、标签集合、预制体覆盖表与组件字段级变更）；
//! - [`ScenePatch::apply`] 与 [`ScenePatch::invert`] 严格校验前置状态并支持无损正/逆向应用，
//!   满足 `patch.apply(a) == b` 与 `patch.invert().apply(b) == a`；
//! - [`propagate_prefab_library_update`] 将 [`PrefabLibrary`] 中预制体模板的基类变更传播到场景实例，
//!   严格保留实例级覆盖优先级，并安全清理因模板删减子节点导致的失效 `child_overrides`；
//! - [`extract_prefab_instance_overrides`] 从编辑后的组件集合反向提取最小字段级 [`ComponentOverride`]。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{CanonicalRonDocument, to_canonical_ron};
use crate::diagnostics::{RonDiagnostic, RonDiagnosticReport};
use crate::error::{PersistError, PersistResult};
use crate::id::PersistentId;
use crate::scene::{
    ComponentData, ComponentOverride, FieldOverride, NodeOverride, PrefabInstance, PrefabLibrary,
    PrefabTemplate, PropertyValue, ResolvedNode, ResolvedScene, SceneDocument, SceneNode,
    SceneTransform,
};

/// 记录单值字段变更前后的无损状态对（用于严格前置校验与逆向补丁生成）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueChange<T> {
    /// 变更前的原始值。
    pub before: T,
    /// 变更后的目标值。
    pub after: T,
}

impl<T: Clone> ValueChange<T> {
    /// 构造一条值变更记录。
    #[must_use]
    pub const fn new(before: T, after: T) -> Self {
        Self { before, after }
    }

    /// 交换 `before` 与 `after`，生成无损逆向变更。
    #[must_use]
    pub fn invert(&self) -> Self {
        Self {
            before: self.after.clone(),
            after: self.before.clone(),
        }
    }
}

/// 映射表条目的结构化增删改补丁（按 `BTreeMap` 键确定性排序）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ValueEntryPatch<T> {
    /// 目标中新增条目。
    Added(T),
    /// 基准中存在、目标中移除的条目（保留原值以支持无损逆向）。
    Removed(T),
    /// 键不变但值发生变更。
    Modified {
        /// 变更前的值。
        before: T,
        /// 变更后的值。
        after: T,
    },
}

impl<T: Clone> ValueEntryPatch<T> {
    /// 生成无损逆向条目补丁。
    #[must_use]
    pub fn invert(&self) -> Self {
        match self {
            Self::Added(v) => Self::Removed(v.clone()),
            Self::Removed(v) => Self::Added(v.clone()),
            Self::Modified { before, after } => Self::Modified {
                before: after.clone(),
                after: before.clone(),
            },
        }
    }
}

/// 组件内单个属性字段的结构化差异。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PropertyPatch {
    /// 新增字段。
    Added(PropertyValue),
    /// 移除字段（保留旧值以支持 Undo）。
    Removed(PropertyValue),
    /// 修改已有字段值。
    Modified {
        /// 变更前的属性值。
        before: PropertyValue,
        /// 变更后的属性值。
        after: PropertyValue,
    },
}

impl PropertyPatch {
    /// 生成无损逆向属性补丁。
    #[must_use]
    pub fn invert(&self) -> Self {
        match self {
            Self::Added(val) => Self::Removed(val.clone()),
            Self::Removed(val) => Self::Added(val.clone()),
            Self::Modified { before, after } => Self::Modified {
                before: after.clone(),
                after: before.clone(),
            },
        }
    }
}

/// 节点上单个组件的结构化差异。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ComponentPatch {
    /// 新增整个组件。
    Added(ComponentData),
    /// 移除整个组件（保留完整数据以支持 Undo）。
    Removed(ComponentData),
    /// 组件存在但部分属性发生字段级变更。
    Modified {
        /// 按字段名确定性排序的属性级补丁映射。
        fields: BTreeMap<String, PropertyPatch>,
    },
}

impl ComponentPatch {
    /// 生成无损逆向组件补丁。
    #[must_use]
    pub fn invert(&self) -> Self {
        match self {
            Self::Added(data) => Self::Removed(data.clone()),
            Self::Removed(data) => Self::Added(data.clone()),
            Self::Modified { fields } => Self::Modified {
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.clone(), v.invert()))
                    .collect(),
            },
        }
    }

    /// 统计本次组件补丁包含的属性级操作数（整组件增删按 1 计）。
    #[must_use]
    pub fn property_change_count(&self) -> usize {
        match self {
            Self::Added(_) | Self::Removed(_) => 1,
            Self::Modified { fields } => fields.len(),
        }
    }
}

/// 节点 `prefab` 实例化引用的结构化差异。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PrefabInstancePatch {
    /// 节点新挂载了预制体实例。
    Attached(PrefabInstance),
    /// 节点解除了预制体实例绑定（保留原实例以便 Undo）。
    Detached(PrefabInstance),
    /// 节点预制体实例的模板 ID 或覆盖表发生增量变更。
    Modified {
        /// 模板 ID 变更（若切换了基类预制体）。
        template_id: Option<ValueChange<String>>,
        /// 根节点组件覆盖表差异。
        overrides: BTreeMap<String, ValueEntryPatch<ComponentOverride>>,
        /// 预制体内部子节点覆盖表差异。
        child_overrides: BTreeMap<String, ValueEntryPatch<NodeOverride>>,
    },
}

impl PrefabInstancePatch {
    /// 生成无损逆向预制体实例补丁。
    #[must_use]
    pub fn invert(&self) -> Self {
        match self {
            Self::Attached(inst) => Self::Detached(inst.clone()),
            Self::Detached(inst) => Self::Attached(inst.clone()),
            Self::Modified {
                template_id,
                overrides,
                child_overrides,
            } => Self::Modified {
                template_id: template_id.as_ref().map(ValueChange::invert),
                overrides: overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), v.invert()))
                    .collect(),
                child_overrides: child_overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), v.invert()))
                    .collect(),
            },
        }
    }
}

/// 既有场景节点内部字段与组件的结构化差异。
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeFieldPatch {
    /// `persistent_id` 变更。
    pub persistent_id: Option<ValueChange<Option<PersistentId>>>,
    /// `name` 变更。
    pub name: Option<ValueChange<String>>,
    /// `parent` 变更。
    pub parent: Option<ValueChange<Option<String>>>,
    /// `enabled` 变更。
    pub enabled: Option<ValueChange<bool>>,
    /// `transform` 变更。
    pub transform: Option<ValueChange<SceneTransform>>,
    /// 新增的标签集合。
    pub added_tags: BTreeSet<String>,
    /// 移除的标签集合。
    pub removed_tags: BTreeSet<String>,
    /// 预制体实例与覆盖差异。
    pub prefab: Option<PrefabInstancePatch>,
    /// 节点本地组件差异（按组件名确定性排序）。
    pub components: BTreeMap<String, ComponentPatch>,
}

impl NodeFieldPatch {
    /// 判断节点是否存在任意字段或组件变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.persistent_id.is_none()
            && self.name.is_none()
            && self.parent.is_none()
            && self.enabled.is_none()
            && self.transform.is_none()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
            && self.prefab.is_none()
            && self.components.is_empty()
    }

    /// 生成无损逆向节点字段补丁。
    #[must_use]
    pub fn invert(&self) -> Self {
        Self {
            persistent_id: self.persistent_id.as_ref().map(ValueChange::invert),
            name: self.name.as_ref().map(ValueChange::invert),
            parent: self.parent.as_ref().map(ValueChange::invert),
            enabled: self.enabled.as_ref().map(ValueChange::invert),
            transform: self.transform.as_ref().map(ValueChange::invert),
            added_tags: self.removed_tags.clone(),
            removed_tags: self.added_tags.clone(),
            prefab: self.prefab.as_ref().map(PrefabInstancePatch::invert),
            components: self
                .components
                .iter()
                .map(|(k, v)| (k.clone(), v.invert()))
                .collect(),
        }
    }
}

/// 场景中单个节点实体的结构化差异（增删改）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SceneNodePatch {
    /// 新增节点实体。
    Added(SceneNode),
    /// 移除节点实体（保留完整节点快照以支持无损 Undo）。
    Removed(SceneNode),
    /// 修改已有节点的字段、预制体覆盖或组件属性。
    Modified(NodeFieldPatch),
}

impl SceneNodePatch {
    /// 生成无损逆向节点补丁。
    #[must_use]
    pub fn invert(&self) -> Self {
        match self {
            Self::Added(node) => Self::Removed(node.clone()),
            Self::Removed(node) => Self::Added(node.clone()),
            Self::Modified(fields) => Self::Modified(fields.invert()),
        }
    }
}

/// [`ScenePatch`] 的结构化变更统计摘要。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenePatchSummary {
    /// 新增节点数量。
    pub added_nodes: usize,
    /// 删除节点数量。
    pub removed_nodes: usize,
    /// 修改节点数量。
    pub modified_nodes: usize,
    /// 受影响的组件补丁条目数。
    pub component_changes: usize,
    /// 受影响的属性级变更条目数。
    pub property_changes: usize,
    /// 场景元数据变更条目数。
    pub metadata_changes: usize,
    /// 场景级预制体覆盖变更数。
    pub prefab_changes: usize,
}

/// 两个 [`SceneDocument`] 之间的确定性结构化差异补丁。
///
/// 全部映射均采用 `BTreeMap` / `BTreeSet`，支持规范化 RON 序列化、BLAKE3 内容摘要、
/// 严格前置校验应用与无损逆向补丁（供编辑器 Undo/Redo 栈与热编辑同步消费）。
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenePatch {
    /// `schema_version` 变更。
    pub schema_version: Option<ValueChange<u32>>,
    /// `scene_id` 变更。
    pub scene_id: Option<ValueChange<String>>,
    /// `name` 变更。
    pub name: Option<ValueChange<String>>,
    /// 场景级元数据差异。
    pub metadata: BTreeMap<String, ValueEntryPatch<String>>,
    /// 节点级增删改差异（按节点 ID 字典序排列）。
    pub nodes: BTreeMap<String, SceneNodePatch>,
}

impl ScenePatch {
    /// 计算 `base -> target` 的确定性结构化场景差异补丁。
    #[must_use]
    pub fn diff(base: &SceneDocument, target: &SceneDocument) -> Self {
        let schema_version = (base.schema_version != target.schema_version)
            .then(|| ValueChange::new(base.schema_version, target.schema_version));
        let scene_id = (base.scene_id != target.scene_id)
            .then(|| ValueChange::new(base.scene_id.clone(), target.scene_id.clone()));
        let name = (base.name != target.name)
            .then(|| ValueChange::new(base.name.clone(), target.name.clone()));

        let metadata = diff_btree_map(&base.metadata, &target.metadata);
        let mut nodes = BTreeMap::new();

        for (id, base_node) in &base.nodes {
            match target.nodes.get(id) {
                None => {
                    nodes.insert(id.clone(), SceneNodePatch::Removed(base_node.clone()));
                }
                Some(target_node) => {
                    let field_patch = diff_scene_node(base_node, target_node);
                    if !field_patch.is_empty() {
                        nodes.insert(id.clone(), SceneNodePatch::Modified(field_patch));
                    }
                }
            }
        }
        for (id, target_node) in &target.nodes {
            if !base.nodes.contains_key(id) {
                nodes.insert(id.clone(), SceneNodePatch::Added(target_node.clone()));
            }
        }

        Self {
            schema_version,
            scene_id,
            name,
            metadata,
            nodes,
        }
    }

    /// 判断补丁是否为空（两个场景文档结构完全等价）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schema_version.is_none()
            && self.scene_id.is_none()
            && self.name.is_none()
            && self.metadata.is_empty()
            && self.nodes.is_empty()
    }

    /// 生成无损逆向补丁（若 `self` 表示 `A -> B`，则 `self.invert()` 表示 `B -> A`）。
    #[must_use]
    pub fn invert(&self) -> Self {
        Self {
            schema_version: self.schema_version.as_ref().map(ValueChange::invert),
            scene_id: self.scene_id.as_ref().map(ValueChange::invert),
            name: self.name.as_ref().map(ValueChange::invert),
            metadata: self
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.invert()))
                .collect(),
            nodes: self
                .nodes
                .iter()
                .map(|(k, v)| (k.clone(), v.invert()))
                .collect(),
        }
    }

    /// 将补丁严格应用到基准 [`SceneDocument`]，返回新场景文档而不修改原基准。
    ///
    /// # Errors
    ///
    /// 当基准文档与补丁记录的任意 `before` 前置条件冲突（例如目标节点已被他人修改或删除）时
    /// 返回 [`PersistError::SnapshotDiffConflict`]。
    pub fn apply(&self, base: &SceneDocument) -> PersistResult<SceneDocument> {
        let mut next = base.clone();

        if let Some(change) = &self.schema_version {
            ensure_eq(
                "schema_version",
                &next.schema_version,
                &change.before,
                "schema_version mismatch",
            )?;
            next.schema_version = change.after;
        }
        if let Some(change) = &self.scene_id {
            ensure_eq(
                "scene_id",
                &next.scene_id,
                &change.before,
                "scene_id mismatch",
            )?;
            next.scene_id.clone_from(&change.after);
        }
        if let Some(change) = &self.name {
            ensure_eq("name", &next.name, &change.before, "scene name mismatch")?;
            next.name.clone_from(&change.after);
        }

        apply_btree_map_patch(&mut next.metadata, &self.metadata, "metadata")?;

        for (node_id, node_patch) in &self.nodes {
            match node_patch {
                SceneNodePatch::Added(node) => {
                    if next.nodes.contains_key(node_id) {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: format!("nodes[\"{node_id}\"]"),
                            reason: String::from("cannot add node that already exists in base"),
                        });
                    }
                    next.nodes.insert(node_id.clone(), node.clone());
                }
                SceneNodePatch::Removed(expected) => {
                    let Some(existing) = next.nodes.get(node_id) else {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: format!("nodes[\"{node_id}\"]"),
                            reason: String::from("cannot remove node missing from base"),
                        });
                    };
                    if existing != expected {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: format!("nodes[\"{node_id}\"]"),
                            reason: String::from("base node does not match expected removed node"),
                        });
                    }
                    next.nodes.remove(node_id);
                }
                SceneNodePatch::Modified(field_patch) => {
                    let Some(existing) = next.nodes.get_mut(node_id) else {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: format!("nodes[\"{node_id}\"]"),
                            reason: String::from("cannot modify node missing from base"),
                        });
                    };
                    apply_node_field_patch(existing, field_patch, node_id)?;
                }
            }
        }

        Ok(next)
    }

    /// 依次合并两个连续补丁（`base --first--> mid --second--> target`），输出最简规范化 [`ScenePatch`]。
    ///
    /// # Errors
    ///
    /// 当 `first` 或 `second` 无法无冲突应用时返回 [`PersistError::SnapshotDiffConflict`]。
    pub fn compose(first: &Self, second: &Self, base: &SceneDocument) -> PersistResult<Self> {
        let mid = first.apply(base)?;
        let target = second.apply(&mid)?;
        Ok(Self::diff(base, &target))
    }

    /// 统计补丁中的节点、组件、属性与元数据变更数量。
    #[must_use]
    pub fn summary(&self) -> ScenePatchSummary {
        let mut summary = ScenePatchSummary {
            metadata_changes: self.metadata.len(),
            ..ScenePatchSummary::default()
        };
        for node_patch in self.nodes.values() {
            match node_patch {
                SceneNodePatch::Added(_) => summary.added_nodes += 1,
                SceneNodePatch::Removed(_) => summary.removed_nodes += 1,
                SceneNodePatch::Modified(fields) => {
                    summary.modified_nodes += 1;
                    if fields.prefab.is_some() {
                        summary.prefab_changes += 1;
                    }
                    summary.component_changes += fields.components.len();
                    for comp_patch in fields.components.values() {
                        summary.property_changes += comp_patch.property_change_count();
                    }
                }
            }
        }
        summary
    }

    /// 将补丁编码为跨平台逐字节确定的规范化 RON 文档。
    ///
    /// # Errors
    ///
    /// 当补丁包含非有限浮点或序列化失败时返回 [`PersistError`]。
    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    /// 计算补丁规范化 RON 文本的 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化编码失败时返回 [`PersistError`]。
    pub fn content_digest(&self) -> PersistResult<[u8; 32]> {
        Ok(self.to_canonical_ron()?.digest)
    }
}

/// 预制体基类更新传播后，单个已展开节点的差异描述。
#[derive(Debug, Clone, PartialEq)]
pub enum ResolvedNodeChange {
    /// 因预制体新增子节点而在展开场景中新出现的节点。
    Added(ResolvedNode),
    /// 因预制体移除子节点而从展开场景中消失的节点。
    Removed(ResolvedNode),
    /// 既有展开节点的属性或组件发生变更。
    Modified {
        /// 节点名称变更。
        name: Option<ValueChange<String>>,
        /// 启用状态变更。
        enabled: Option<ValueChange<bool>>,
        /// 局部变换变更。
        transform: Option<ValueChange<SceneTransform>>,
        /// 新增标签。
        added_tags: BTreeSet<String>,
        /// 移除标签。
        removed_tags: BTreeSet<String>,
        /// 最终生效组件差异。
        components: BTreeMap<String, ComponentPatch>,
    },
}

/// 预制体基类更新向场景实例传播的完整结果（含保留覆盖、清理报告与展开前后差异）。
#[derive(Debug, Clone, PartialEq)]
pub struct PrefabPropagationResult {
    /// 与最新 [`PrefabLibrary`] 对齐后的场景文档（保留所有有效实例覆盖，清理失效 `child_overrides`）。
    pub reconciled_scene: SceneDocument,
    /// `原场景 -> reconciled_scene` 的可逆补丁（若无失效覆盖需要清理则为空补丁）。
    pub scene_patch: ScenePatch,
    /// 更新前展开的场景快照。
    pub resolved_before: ResolvedScene,
    /// 更新后展开的场景快照。
    pub resolved_after: ResolvedScene,
    /// 受预制体更新影响的展开节点差异映射（按展开节点 ID 确定性排序）。
    pub affected_nodes: BTreeMap<String, ResolvedNodeChange>,
    /// 被实例级覆盖成功屏蔽、未被预制体基类改动覆盖的组件/字段路径（键为场景节点 ID）。
    pub preserved_overrides: BTreeMap<String, Vec<String>>,
    /// 因预制体删除子节点而被自动清理的失效 `child_overrides`（键为场景节点 ID）。
    pub pruned_child_overrides: BTreeMap<String, Vec<String>>,
    /// 传播过程中产生的非阻断告警诊断（例如清理了失效子节点覆盖）。
    pub diagnostics: RonDiagnosticReport,
}

impl PrefabPropagationResult {
    /// 返回受本次预制体更新影响的展开节点数量。
    #[must_use]
    pub fn affected_node_count(&self) -> usize {
        self.affected_nodes.len()
    }
}

/// 将 [`PrefabLibrary`] 的基类预制体更新传播到 [`SceneDocument`] 的所有实例：
/// 1. 严格保留实例级 `overrides`、`child_overrides` 与节点本地 `components`（实例覆盖优先于模板基类）；
/// 2. 若预制体模板移除了某些内部子节点，自动清理场景实例中对应的悬空 `child_overrides`，
///    生成可逆 [`ScenePatch`] 与 `Warning` 级诊断，避免阻塞热编辑；
/// 3. 对比更新前后的 [`ResolvedScene`]，输出确定性的 `affected_nodes` 与 `preserved_overrides`。
///
/// # Errors
///
/// 当旧/新预制体库或场景存在阻断性校验错误（例如缺失引用的模板或循环预制体）时返回 [`RonDiagnosticReport`]。
pub fn propagate_prefab_library_update(
    scene: &SceneDocument,
    previous_prefabs: &PrefabLibrary,
    updated_prefabs: &PrefabLibrary,
    context: &str,
) -> Result<PrefabPropagationResult, RonDiagnosticReport> {
    let resolved_before = scene.resolve_with_prefabs(context, previous_prefabs)?;

    let mut reconciled_scene = scene.clone();
    let mut pruned_child_overrides: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut preserved_overrides: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut diagnostics = RonDiagnosticReport::new();

    for (node_id, node) in &mut reconciled_scene.nodes {
        let Some(inst) = &mut node.prefab else {
            continue;
        };

        // 1. 清理因模板删除子节点而失效的 child_overrides，确保更新后场景仍可通过严格校验。
        if let Some(updated_tpl) = updated_prefabs.get(&inst.template_id) {
            let stale_children: Vec<String> = inst
                .child_overrides
                .keys()
                .filter(|child_id| {
                    !updated_tpl.nodes.contains_key(*child_id)
                        || *child_id == &updated_tpl.root_node_id
                })
                .cloned()
                .collect();

            if !stale_children.is_empty() {
                for stale_id in &stale_children {
                    inst.child_overrides.remove(stale_id);
                    diagnostics.push(
                        RonDiagnostic::warning(
                            "PREFAB_PRUNED_STALE_CHILD_OVERRIDE",
                            context,
                            format!(
                                "pruned stale child_override `{stale_id}` on node `{node_id}` because prefab `{}` no longer defines that child",
                                inst.template_id
                            ),
                            "Review the updated prefab hierarchy if this child override needs to be re-applied to a renamed child.",
                        )
                        .with_field_path(format!(
                            "nodes[\"{node_id}\"].prefab.child_overrides[\"{stale_id}\"]"
                        )),
                    );
                }
                pruned_child_overrides.insert(node_id.clone(), stale_children);
            }
        }

        // 2. 记录本节点全部有效实例级覆盖与本地组件路径（确定性排序）。
        let mut preserved = BTreeSet::new();
        for (comp_name, ov) in &inst.overrides {
            match ov {
                ComponentOverride::Replace(_) => {
                    preserved.insert(format!("overrides.{comp_name} (replace)"));
                }
                ComponentOverride::Remove => {
                    preserved.insert(format!("overrides.{comp_name} (remove)"));
                }
                ComponentOverride::Patch(fields) => {
                    for field_name in fields.keys() {
                        preserved.insert(format!("overrides.{comp_name}.{field_name}"));
                    }
                }
            }
        }
        for (child_id, child_ov) in &inst.child_overrides {
            if child_ov.name.is_some() {
                preserved.insert(format!("child_overrides.{child_id}.name"));
            }
            if child_ov.enabled.is_some() {
                preserved.insert(format!("child_overrides.{child_id}.enabled"));
            }
            if child_ov.transform.is_some() {
                preserved.insert(format!("child_overrides.{child_id}.transform"));
            }
            for (comp_name, ov) in &child_ov.components {
                match ov {
                    ComponentOverride::Replace(_) => {
                        preserved
                            .insert(format!("child_overrides.{child_id}.{comp_name} (replace)"));
                    }
                    ComponentOverride::Remove => {
                        preserved
                            .insert(format!("child_overrides.{child_id}.{comp_name} (remove)"));
                    }
                    ComponentOverride::Patch(fields) => {
                        for field_name in fields.keys() {
                            preserved.insert(format!(
                                "child_overrides.{child_id}.{comp_name}.{field_name}"
                            ));
                        }
                    }
                }
            }
        }
        for (comp_name, comp_data) in &node.components {
            if comp_data.fields.is_empty() {
                preserved.insert(format!("local.{comp_name}"));
            } else {
                for field_name in comp_data.fields.keys() {
                    preserved.insert(format!("local.{comp_name}.{field_name}"));
                }
            }
        }
        if !preserved.is_empty() {
            preserved_overrides.insert(node_id.clone(), preserved.into_iter().collect());
        }
    }

    let resolved_after = reconciled_scene.resolve_with_prefabs(context, updated_prefabs)?;
    let scene_patch = ScenePatch::diff(scene, &reconciled_scene);
    let affected_nodes = diff_resolved_scenes(&resolved_before, &resolved_after);

    Ok(PrefabPropagationResult {
        reconciled_scene,
        scene_patch,
        resolved_before,
        resolved_after,
        affected_nodes,
        preserved_overrides,
        pruned_child_overrides,
        diagnostics,
    })
}

/// 将编辑器中修改后的实例组件表与预制体模板基线做结构化对比，提取最小字段级 [`ComponentOverride`] 集合。
///
/// 典型用途：编辑器用户在视口/属性面板直接修改某个预制体实例的组件属性后，自动生成最小 `Patch`/`Replace`/`Remove`
/// 覆盖写回 [`PrefabInstance::overrides`]，而不是把整份模板数据复制到场景中。
///
/// # Errors
///
/// 当预制体模板或预制体库校验失败（例如模板缺失根节点或存在嵌套环）时返回 [`RonDiagnosticReport`]。
pub fn extract_prefab_instance_overrides(
    template: &PrefabTemplate,
    edited_components: &BTreeMap<String, ComponentData>,
    library: &PrefabLibrary,
    context: &str,
) -> Result<BTreeMap<String, ComponentOverride>, RonDiagnosticReport> {
    // 构造一个仅包含该预制体无覆盖实例的临时场景，复用完整嵌套展开语义得到基线组件表。
    let mut temp_lib = library.clone();
    temp_lib.insert(template.clone());
    let mut probe_scene = SceneDocument::new("__prefab_probe", "PrefabProbe");
    let mut probe_node = SceneNode::new("probe", "Probe");
    probe_node.prefab = Some(PrefabInstance::new(&template.id));
    probe_scene.insert_node(probe_node);

    let resolved = probe_scene.resolve_with_prefabs(context, &temp_lib)?;
    let base_components = resolved
        .node("probe")
        .map(|n| &n.components)
        .cloned()
        .unwrap_or_default();

    let mut overrides = BTreeMap::new();

    for (comp_name, base_comp) in &base_components {
        match edited_components.get(comp_name) {
            None => {
                overrides.insert(comp_name.clone(), ComponentOverride::Remove);
            }
            Some(edited_comp) => {
                let mut field_patches = BTreeMap::new();
                for (field_name, base_val) in &base_comp.fields {
                    match edited_comp.fields.get(field_name) {
                        None => {
                            field_patches.insert(field_name.clone(), FieldOverride::Remove);
                        }
                        Some(edited_val) if edited_val != base_val => {
                            field_patches
                                .insert(field_name.clone(), FieldOverride::Set(edited_val.clone()));
                        }
                        Some(_) => {}
                    }
                }
                for (field_name, edited_val) in &edited_comp.fields {
                    if !base_comp.fields.contains_key(field_name) {
                        field_patches
                            .insert(field_name.clone(), FieldOverride::Set(edited_val.clone()));
                    }
                }
                if !field_patches.is_empty() {
                    overrides.insert(comp_name.clone(), ComponentOverride::Patch(field_patches));
                }
            }
        }
    }

    for (comp_name, edited_comp) in edited_components {
        if !base_components.contains_key(comp_name) {
            overrides.insert(
                comp_name.clone(),
                ComponentOverride::Replace(edited_comp.clone()),
            );
        }
    }

    Ok(overrides)
}

fn diff_scene_node(base: &SceneNode, target: &SceneNode) -> NodeFieldPatch {
    let persistent_id = (base.persistent_id != target.persistent_id)
        .then(|| ValueChange::new(base.persistent_id, target.persistent_id));
    let name = (base.name != target.name)
        .then(|| ValueChange::new(base.name.clone(), target.name.clone()));
    let parent = (base.parent != target.parent)
        .then(|| ValueChange::new(base.parent.clone(), target.parent.clone()));
    let enabled =
        (base.enabled != target.enabled).then(|| ValueChange::new(base.enabled, target.enabled));
    let transform = (base.transform != target.transform)
        .then(|| ValueChange::new(base.transform, target.transform));

    let added_tags: BTreeSet<String> = target.tags.difference(&base.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = base.tags.difference(&target.tags).cloned().collect();

    let prefab = diff_prefab_instance(base.prefab.as_ref(), target.prefab.as_ref());
    let components = diff_component_map(&base.components, &target.components);

    NodeFieldPatch {
        persistent_id,
        name,
        parent,
        enabled,
        transform,
        added_tags,
        removed_tags,
        prefab,
        components,
    }
}

fn diff_prefab_instance(
    base: Option<&PrefabInstance>,
    target: Option<&PrefabInstance>,
) -> Option<PrefabInstancePatch> {
    match (base, target) {
        (None, None) => None,
        (None, Some(t)) => Some(PrefabInstancePatch::Attached(t.clone())),
        (Some(b), None) => Some(PrefabInstancePatch::Detached(b.clone())),
        (Some(b), Some(t)) => {
            let template_id = (b.template_id != t.template_id)
                .then(|| ValueChange::new(b.template_id.clone(), t.template_id.clone()));
            let overrides = diff_btree_map(&b.overrides, &t.overrides);
            let child_overrides = diff_btree_map(&b.child_overrides, &t.child_overrides);
            if template_id.is_none() && overrides.is_empty() && child_overrides.is_empty() {
                None
            } else {
                Some(PrefabInstancePatch::Modified {
                    template_id,
                    overrides,
                    child_overrides,
                })
            }
        }
    }
}

fn diff_component_map(
    base: &BTreeMap<String, ComponentData>,
    target: &BTreeMap<String, ComponentData>,
) -> BTreeMap<String, ComponentPatch> {
    let mut out = BTreeMap::new();
    for (comp_name, base_comp) in base {
        match target.get(comp_name) {
            None => {
                out.insert(
                    comp_name.clone(),
                    ComponentPatch::Removed(base_comp.clone()),
                );
            }
            Some(target_comp) => {
                let fields = diff_property_map(&base_comp.fields, &target_comp.fields);
                if !fields.is_empty() {
                    out.insert(comp_name.clone(), ComponentPatch::Modified { fields });
                }
            }
        }
    }
    for (comp_name, target_comp) in target {
        if !base.contains_key(comp_name) {
            out.insert(
                comp_name.clone(),
                ComponentPatch::Added(target_comp.clone()),
            );
        }
    }
    out
}

fn diff_property_map(
    base: &BTreeMap<String, PropertyValue>,
    target: &BTreeMap<String, PropertyValue>,
) -> BTreeMap<String, PropertyPatch> {
    let mut out = BTreeMap::new();
    for (key, base_val) in base {
        match target.get(key) {
            None => {
                out.insert(key.clone(), PropertyPatch::Removed(base_val.clone()));
            }
            Some(target_val) if target_val != base_val => {
                out.insert(
                    key.clone(),
                    PropertyPatch::Modified {
                        before: base_val.clone(),
                        after: target_val.clone(),
                    },
                );
            }
            Some(_) => {}
        }
    }
    for (key, target_val) in target {
        if !base.contains_key(key) {
            out.insert(key.clone(), PropertyPatch::Added(target_val.clone()));
        }
    }
    out
}

fn diff_btree_map<T: PartialEq + Clone>(
    base: &BTreeMap<String, T>,
    target: &BTreeMap<String, T>,
) -> BTreeMap<String, ValueEntryPatch<T>> {
    let mut out = BTreeMap::new();
    for (key, base_val) in base {
        match target.get(key) {
            None => {
                out.insert(key.clone(), ValueEntryPatch::Removed(base_val.clone()));
            }
            Some(target_val) if target_val != base_val => {
                out.insert(
                    key.clone(),
                    ValueEntryPatch::Modified {
                        before: base_val.clone(),
                        after: target_val.clone(),
                    },
                );
            }
            Some(_) => {}
        }
    }
    for (key, target_val) in target {
        if !base.contains_key(key) {
            out.insert(key.clone(), ValueEntryPatch::Added(target_val.clone()));
        }
    }
    out
}

fn apply_node_field_patch(
    node: &mut SceneNode,
    patch: &NodeFieldPatch,
    node_id: &str,
) -> PersistResult<()> {
    let prefix = format!("nodes[\"{node_id}\"]");

    if let Some(change) = &patch.persistent_id {
        ensure_eq(
            &format!("{prefix}.persistent_id"),
            &node.persistent_id,
            &change.before,
            "persistent_id mismatch",
        )?;
        node.persistent_id = change.after;
    }
    if let Some(change) = &patch.name {
        ensure_eq(
            &format!("{prefix}.name"),
            &node.name,
            &change.before,
            "node name mismatch",
        )?;
        node.name.clone_from(&change.after);
    }
    if let Some(change) = &patch.parent {
        ensure_eq(
            &format!("{prefix}.parent"),
            &node.parent,
            &change.before,
            "node parent mismatch",
        )?;
        node.parent.clone_from(&change.after);
    }
    if let Some(change) = &patch.enabled {
        ensure_eq(
            &format!("{prefix}.enabled"),
            &node.enabled,
            &change.before,
            "node enabled flag mismatch",
        )?;
        node.enabled = change.after;
    }
    if let Some(change) = &patch.transform {
        ensure_eq(
            &format!("{prefix}.transform"),
            &node.transform,
            &change.before,
            "node transform mismatch",
        )?;
        node.transform = change.after;
    }

    for tag in &patch.removed_tags {
        if !node.tags.remove(tag) {
            return Err(PersistError::SnapshotDiffConflict {
                key: format!("{prefix}.tags[\"{tag}\"]"),
                reason: String::from("cannot remove tag missing from base node"),
            });
        }
    }
    for tag in &patch.added_tags {
        if !node.tags.insert(tag.clone()) {
            return Err(PersistError::SnapshotDiffConflict {
                key: format!("{prefix}.tags[\"{tag}\"]"),
                reason: String::from("cannot add tag that already exists on base node"),
            });
        }
    }

    if let Some(prefab_patch) = &patch.prefab {
        apply_prefab_instance_patch(&mut node.prefab, prefab_patch, &format!("{prefix}.prefab"))?;
    }

    for (comp_name, comp_patch) in &patch.components {
        let comp_path = format!("{prefix}.components[\"{comp_name}\"]");
        match comp_patch {
            ComponentPatch::Added(data) => {
                if node.components.contains_key(comp_name) {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: comp_path,
                        reason: String::from("cannot add component that already exists"),
                    });
                }
                node.components.insert(comp_name.clone(), data.clone());
            }
            ComponentPatch::Removed(expected) => {
                let Some(existing) = node.components.get(comp_name) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: comp_path,
                        reason: String::from("cannot remove component missing from base node"),
                    });
                };
                if existing != expected {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: comp_path,
                        reason: String::from("base component does not match expected removed data"),
                    });
                }
                node.components.remove(comp_name);
            }
            ComponentPatch::Modified { fields } => {
                let Some(existing) = node.components.get_mut(comp_name) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: comp_path,
                        reason: String::from("cannot modify component missing from base node"),
                    });
                };
                apply_property_map_patch(&mut existing.fields, fields, &comp_path)?;
            }
        }
    }

    Ok(())
}

fn apply_prefab_instance_patch(
    slot: &mut Option<PrefabInstance>,
    patch: &PrefabInstancePatch,
    path: &str,
) -> PersistResult<()> {
    match patch {
        PrefabInstancePatch::Attached(inst) => {
            if slot.is_some() {
                return Err(PersistError::SnapshotDiffConflict {
                    key: path.to_owned(),
                    reason: String::from("cannot attach prefab when node already has one"),
                });
            }
            *slot = Some(inst.clone());
            Ok(())
        }
        PrefabInstancePatch::Detached(expected) => {
            let Some(existing) = slot.as_ref() else {
                return Err(PersistError::SnapshotDiffConflict {
                    key: path.to_owned(),
                    reason: String::from("cannot detach prefab from node without prefab"),
                });
            };
            if existing != expected {
                return Err(PersistError::SnapshotDiffConflict {
                    key: path.to_owned(),
                    reason: String::from("existing prefab instance does not match expected value"),
                });
            }
            *slot = None;
            Ok(())
        }
        PrefabInstancePatch::Modified {
            template_id,
            overrides,
            child_overrides,
        } => {
            let Some(existing) = slot.as_mut() else {
                return Err(PersistError::SnapshotDiffConflict {
                    key: path.to_owned(),
                    reason: String::from("cannot modify prefab on node without prefab"),
                });
            };
            if let Some(change) = template_id {
                ensure_eq(
                    &format!("{path}.template_id"),
                    &existing.template_id,
                    &change.before,
                    "prefab template_id mismatch",
                )?;
                existing.template_id.clone_from(&change.after);
            }
            apply_btree_map_patch(
                &mut existing.overrides,
                overrides,
                &format!("{path}.overrides"),
            )?;
            apply_btree_map_patch(
                &mut existing.child_overrides,
                child_overrides,
                &format!("{path}.child_overrides"),
            )?;
            Ok(())
        }
    }
}

fn apply_property_map_patch(
    fields: &mut BTreeMap<String, PropertyValue>,
    patches: &BTreeMap<String, PropertyPatch>,
    comp_path: &str,
) -> PersistResult<()> {
    for (field_name, patch) in patches {
        let field_path = format!("{comp_path}.fields[\"{field_name}\"]");
        match patch {
            PropertyPatch::Added(val) => {
                if fields.contains_key(field_name) {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: field_path,
                        reason: String::from("cannot add property that already exists"),
                    });
                }
                fields.insert(field_name.clone(), val.clone());
            }
            PropertyPatch::Removed(expected) => {
                let Some(existing) = fields.get(field_name) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: field_path,
                        reason: String::from("cannot remove property missing from base"),
                    });
                };
                if existing != expected {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: field_path,
                        reason: String::from("base property does not match expected removed value"),
                    });
                }
                fields.remove(field_name);
            }
            PropertyPatch::Modified { before, after } => {
                let Some(existing) = fields.get_mut(field_name) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: field_path,
                        reason: String::from("cannot modify property missing from base"),
                    });
                };
                if existing != before {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: field_path,
                        reason: String::from("base property does not match expected before value"),
                    });
                }
                *existing = after.clone();
            }
        }
    }
    Ok(())
}

fn apply_btree_map_patch<T: PartialEq + Clone>(
    map: &mut BTreeMap<String, T>,
    patches: &BTreeMap<String, ValueEntryPatch<T>>,
    prefix: &str,
) -> PersistResult<()> {
    for (key, patch) in patches {
        let entry_path = format!("{prefix}[\"{key}\"]");
        match patch {
            ValueEntryPatch::Added(val) => {
                if map.contains_key(key) {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: entry_path,
                        reason: String::from("cannot add entry that already exists"),
                    });
                }
                map.insert(key.clone(), val.clone());
            }
            ValueEntryPatch::Removed(expected) => {
                let Some(existing) = map.get(key) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: entry_path,
                        reason: String::from("cannot remove entry missing from base"),
                    });
                };
                if existing != expected {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: entry_path,
                        reason: String::from("base entry does not match expected removed value"),
                    });
                }
                map.remove(key);
            }
            ValueEntryPatch::Modified { before, after } => {
                let Some(existing) = map.get_mut(key) else {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: entry_path,
                        reason: String::from("cannot modify entry missing from base"),
                    });
                };
                if existing != before {
                    return Err(PersistError::SnapshotDiffConflict {
                        key: entry_path,
                        reason: String::from("base entry does not match expected before value"),
                    });
                }
                *existing = after.clone();
            }
        }
    }
    Ok(())
}

fn diff_resolved_scenes(
    before: &ResolvedScene,
    after: &ResolvedScene,
) -> BTreeMap<String, ResolvedNodeChange> {
    let mut changes = BTreeMap::new();

    for (id, old_node) in &before.nodes {
        match after.nodes.get(id) {
            None => {
                changes.insert(id.clone(), ResolvedNodeChange::Removed(old_node.clone()));
            }
            Some(new_node) => {
                let name = (old_node.name != new_node.name)
                    .then(|| ValueChange::new(old_node.name.clone(), new_node.name.clone()));
                let enabled = (old_node.enabled != new_node.enabled)
                    .then(|| ValueChange::new(old_node.enabled, new_node.enabled));
                let transform = (old_node.transform != new_node.transform)
                    .then(|| ValueChange::new(old_node.transform, new_node.transform));
                let added_tags: BTreeSet<String> =
                    new_node.tags.difference(&old_node.tags).cloned().collect();
                let removed_tags: BTreeSet<String> =
                    old_node.tags.difference(&new_node.tags).cloned().collect();
                let components = diff_component_map(&old_node.components, &new_node.components);

                if name.is_some()
                    || enabled.is_some()
                    || transform.is_some()
                    || !added_tags.is_empty()
                    || !removed_tags.is_empty()
                    || !components.is_empty()
                {
                    changes.insert(
                        id.clone(),
                        ResolvedNodeChange::Modified {
                            name,
                            enabled,
                            transform,
                            added_tags,
                            removed_tags,
                            components,
                        },
                    );
                }
            }
        }
    }

    for (id, new_node) in &after.nodes {
        if !before.nodes.contains_key(id) {
            changes.insert(id.clone(), ResolvedNodeChange::Added(new_node.clone()));
        }
    }

    changes
}

fn ensure_eq<T: PartialEq>(key: &str, actual: &T, expected: &T, reason: &str) -> PersistResult<()> {
    if actual == expected {
        Ok(())
    } else {
        Err(PersistError::SnapshotDiffConflict {
            key: key.to_owned(),
            reason: reason.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        ComponentPatch, PropertyPatch, SceneNodePatch, ScenePatch,
        extract_prefab_instance_overrides, propagate_prefab_library_update,
    };
    use crate::error::PersistError;
    use crate::scene::{
        ComponentData, ComponentOverride, FieldOverride, PrefabInstance, PrefabLibrary,
        PrefabTemplate, PropertyValue, SceneDocument, SceneNode, SceneTransform,
    };

    fn make_base_scene() -> SceneDocument {
        let mut scene = SceneDocument::new("levels/hub", "Hub");
        scene
            .metadata
            .insert(String::from("author"), String::from("designer_a"));

        let mut root = SceneNode::new("root", "WorldRoot");
        root.tags.insert(String::from("level"));
        root.components.insert(
            String::from("Atmosphere"),
            ComponentData::new()
                .with_field("fog_density", PropertyValue::Float(0.02))
                .with_field("sun_color", PropertyValue::Vec3([1.0, 0.95, 0.9])),
        );
        scene.insert_node(root);

        let mut lamp = SceneNode::new("lamp_01", "StreetLamp");
        lamp.parent = Some(String::from("root"));
        lamp.transform = SceneTransform::from_translation([2.0, 0.0, -4.0]);
        lamp.components.insert(
            String::from("Light"),
            ComponentData::new().with_field("intensity", PropertyValue::Float(12.0)),
        );
        scene.insert_node(lamp);
        scene
    }

    #[test]
    fn scene_patch_diff_apply_and_invert_roundtrip_is_lossless() {
        let base = make_base_scene();
        let mut target = base.clone();
        target.name = String::from("Hub Revised");
        target
            .metadata
            .insert(String::from("revision"), String::from("2"));
        if let Some(root) = target.nodes.get_mut("root") {
            root.tags.insert(String::from("baked"));
            if let Some(atmo) = root.components.get_mut("Atmosphere") {
                atmo.fields
                    .insert(String::from("fog_density"), PropertyValue::Float(0.08));
                atmo.fields.insert(
                    String::from("sky_tint"),
                    PropertyValue::Vec3([0.2, 0.4, 0.8]),
                );
                atmo.fields.remove("sun_color");
            }
        }
        target.nodes.remove("lamp_01");
        let mut npc = SceneNode::new("npc_vendor", "Vendor");
        npc.parent = Some(String::from("root"));
        target.insert_node(npc);

        let patch = ScenePatch::diff(&base, &target);
        assert!(!patch.is_empty());
        let summary = patch.summary();
        assert_eq!(summary.added_nodes, 1);
        assert_eq!(summary.removed_nodes, 1);
        assert_eq!(summary.modified_nodes, 1);
        assert_eq!(summary.component_changes, 1);
        assert_eq!(summary.property_changes, 3);

        let Ok(applied) = patch.apply(&base) else {
            panic!("forward patch apply must succeed");
        };
        assert_eq!(applied, target);

        let inverse = patch.invert();
        let Ok(restored) = inverse.apply(&target) else {
            panic!("inverse patch apply must succeed");
        };
        assert_eq!(restored, base);

        let Ok(digest_a) = patch.content_digest() else {
            panic!("patch digest A failed");
        };
        let Ok(digest_b) = ScenePatch::diff(&base, &target).content_digest() else {
            panic!("patch digest B failed");
        };
        assert_eq!(digest_a, digest_b);
    }

    #[test]
    fn scene_patch_apply_rejects_diverged_base_without_mutation() {
        let base = make_base_scene();
        let mut target = base.clone();
        if let Some(lamp) = target.nodes.get_mut("lamp_01")
            && let Some(light) = lamp.components.get_mut("Light")
        {
            light
                .fields
                .insert(String::from("intensity"), PropertyValue::Float(25.0));
        }

        let patch = ScenePatch::diff(&base, &target);
        let mut diverged = base;
        if let Some(lamp) = diverged.nodes.get_mut("lamp_01")
            && let Some(light) = lamp.components.get_mut("Light")
        {
            light
                .fields
                .insert(String::from("intensity"), PropertyValue::Float(99.0));
        }

        let err = patch.apply(&diverged);
        assert!(matches!(
            err,
            Err(PersistError::SnapshotDiffConflict { .. })
        ));
    }

    #[test]
    fn prefab_update_propagates_base_changes_while_preserving_instance_overrides() {
        let mut tpl_v1 = PrefabTemplate {
            schema_version: 1,
            id: String::from("prefabs/turret"),
            name: String::from("Turret"),
            root_node_id: String::from("root"),
            nodes: BTreeMap::new(),
            metadata: BTreeMap::new(),
        };
        let mut root_v1 = SceneNode::new("root", "TurretRoot");
        root_v1.components.insert(
            String::from("Combat"),
            ComponentData::new()
                .with_field("damage", PropertyValue::Int(10))
                .with_field("range", PropertyValue::Float(15.0)),
        );
        tpl_v1.nodes.insert(String::from("root"), root_v1);

        let mut lib_v1 = PrefabLibrary::new();
        lib_v1.insert(tpl_v1.clone());

        let mut scene = SceneDocument::new("levels/fort", "Fort");
        let mut inst_node = SceneNode::new("turret_a", "HeavyTurret");
        let mut inst = PrefabInstance::new("prefabs/turret");
        let mut combat_ov = BTreeMap::new();
        combat_ov.insert(
            String::from("damage"),
            FieldOverride::Set(PropertyValue::Int(45)),
        );
        inst.overrides
            .insert(String::from("Combat"), ComponentOverride::Patch(combat_ov));
        inst_node.prefab = Some(inst);
        scene.insert_node(inst_node);

        let mut tpl_v2 = tpl_v1;
        if let Some(root_v2) = tpl_v2.nodes.get_mut("root")
            && let Some(combat) = root_v2.components.get_mut("Combat")
        {
            combat
                .fields
                .insert(String::from("damage"), PropertyValue::Int(20));
            combat
                .fields
                .insert(String::from("range"), PropertyValue::Float(30.0));
            combat
                .fields
                .insert(String::from("cooldown"), PropertyValue::Float(1.5));
        }
        let mut lib_v2 = PrefabLibrary::new();
        lib_v2.insert(tpl_v2.clone());

        let Ok(result) =
            propagate_prefab_library_update(&scene, &lib_v1, &lib_v2, "fort.scene.ron")
        else {
            panic!("prefab propagation must succeed");
        };
        let Some(turret) = result.resolved_after.node("turret_a") else {
            panic!("resolved turret_a missing");
        };
        let Some(combat) = turret.components.get("Combat") else {
            panic!("Combat component missing");
        };
        // 实例级 damage 覆盖保持为 45，而基类修改的 range 与新增的 cooldown 成功传播。
        assert_eq!(combat.get("damage"), Some(&PropertyValue::Int(45)));
        assert_eq!(combat.get("range"), Some(&PropertyValue::Float(30.0)));
        assert_eq!(combat.get("cooldown"), Some(&PropertyValue::Float(1.5)));
        assert!(result.affected_nodes.contains_key("turret_a"));
        assert!(
            result
                .preserved_overrides
                .get("turret_a")
                .is_some_and(|list| list.iter().any(|p| p == "overrides.Combat.damage"))
        );

        // 验证反向提取最小覆盖与手写覆盖完全等价。
        let Ok(extracted) = extract_prefab_instance_overrides(
            &tpl_v2,
            &turret.components,
            &lib_v2,
            "extract_probe",
        ) else {
            panic!("extract overrides failed");
        };
        assert_eq!(extracted.len(), 1);
        assert_eq!(
            extracted.get("Combat"),
            Some(&ComponentOverride::Patch(BTreeMap::from([(
                String::from("damage"),
                FieldOverride::Set(PropertyValue::Int(45)),
            )])))
        );

        // 校验 SceneNodePatch 枚举结构可精确匹配组件字段级修改。
        let mut edited_scene = scene.clone();
        if let Some(n) = edited_scene.nodes.get_mut("turret_a") {
            n.components.insert(
                String::from("Marker"),
                ComponentData::new().with_field("slot", PropertyValue::Uint(1)),
            );
        }
        let local_patch = ScenePatch::diff(&scene, &edited_scene);
        assert!(matches!(
            local_patch.nodes.get("turret_a"),
            Some(SceneNodePatch::Modified(f)) if matches!(
                f.components.get("Marker"),
                Some(ComponentPatch::Added(_))
            )
        ));
        let mut edited_scene_2 = edited_scene.clone();
        if let Some(n) = edited_scene_2.nodes.get_mut("turret_a")
            && let Some(m) = n.components.get_mut("Marker")
        {
            m.fields
                .insert(String::from("slot"), PropertyValue::Uint(2));
        }
        let prop_patch = ScenePatch::diff(&edited_scene, &edited_scene_2);
        assert!(matches!(
            prop_patch.nodes.get("turret_a"),
            Some(SceneNodePatch::Modified(f)) if matches!(
                f.components.get("Marker"),
                Some(ComponentPatch::Modified { fields }) if matches!(
                    fields.get("slot"),
                    Some(PropertyPatch::Modified {
                        before: PropertyValue::Uint(1),
                        after: PropertyValue::Uint(2),
                    })
                )
            )
        ));
    }
}
