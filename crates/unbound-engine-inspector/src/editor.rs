//! 第三层：`editor` 轻量场景微调器骨架（按 Feature 可裁剪）。
//!
//! 基于 `unbound-ui` 编辑器控件契约搭建：
//! - 场景层级树（[`SceneHierarchyPanel`]：多选与行尾显隐/锁定图标列）；
//! - 可写多轴属性面板（[`InspectorPropertyPanel`]：基于 `#[derive(Inspectable)]` 自动映射并与 Undo/Redo 拖拽合并联动）；
//! - 停靠外壳（[`EditorDockLayout`]：基于 `DockTree` 序列化/恢复往返与拓扑等价校验）；
//! - 快捷键作用域隔离（[`EditorShortcutRouter`]：基于 `ShortcutScopeStack` 分层仲裁与文本输入隔离）；
//! - 3D 视口输入穿透仲裁（[`EditorViewportShell`]：基于 `ViewportInputArbiter` 与 `HitTest::Ignore`）。

use std::collections::BTreeMap;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{
    Entity, FieldValue, Parent, Quat, Vec2 as CoreVec2, Vec3 as CoreVec3, World,
};
use unbound_ui::app::{HostCapabilities, HostProfile, ViewBuilder};
use unbound_ui::icons::FluentIcon;
use unbound_ui::input::{CommandId, FocusScope, InputChord, ScopeId, TriggerPhase};
use unbound_ui::math::{Rect, Vec2 as UiVec2};
use unbound_ui::widgets::{
    CustomViewportDesc, HitTest, PropertyAxis, PropertyDesc, PropertyEditEvent, PropertyGridDesc,
    PropertyGridState, PropertyKind, PropertySection, PropertyValue, ShortcutDispatchOutcome,
    ShortcutScope, ShortcutScopeBinding, ShortcutScopeKind, ShortcutScopeStack,
    TreeHitClickOutcome, TreeRow, TreeRowAction, TreeSelectionModifiers, TreeViewEvent,
    TreeViewState, ViewportId, ViewportInputArbiter, ViewportOverlayRegion, ViewportPointerAction,
    ViewportPointerOutcome, ViewportWheelOutcome, tree_trailing_action_node,
};
use unbound_ui::workspace::{
    ContentId, DEFAULT_DOCK_TREE_MAX_DEPTH, DockTree, LayoutNode, NodeId, SlotId, SplitNode,
    SplitOrientation, TabGroupNode, TabSlot,
};

use crate::error::InspectorError;
use crate::overlay::{
    DEBUG_OVERLAY_TOGGLE_COMMAND_ID, DEFAULT_DEBUG_OVERLAY_HOTKEY, DebugOverlayState,
};
use crate::pie::PieSession;
use crate::registry::{
    EntityName, FieldSnapshot, InspectorComponentRegistry, SnapshotFieldKind, find_entity_by_bits,
};
use crate::undo::{MergeKey, SceneUndoManager};

/// 场景树行尾动作 ID：切换实体显隐（小眼睛图标）。
pub const HIERARCHY_ACTION_VISIBILITY: u32 = 1;

/// 场景树行尾动作 ID：切换实体锁定（锁头图标）。
pub const HIERARCHY_ACTION_LOCK: u32 = 2;

/// 场景树内单个实体的编辑态显隐/锁定状态标记。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityEditorFlags {
    /// 实体在视口中是否可见（默认 `true`）。
    pub visible: bool,
    /// 实体是否已锁定禁止误选/误改（默认 `false`）。
    pub locked: bool,
}

impl Default for EntityEditorFlags {
    fn default() -> Self {
        Self {
            visible: true,
            locked: false,
        }
    }
}

/// 场景层级树面板（封装 `unbound-ui` [`TreeViewState`] 的多选与行尾显隐/锁定图标列）。
#[derive(Debug)]
pub struct SceneHierarchyPanel {
    tree_state: TreeViewState,
    roots: Vec<TreeRow>,
    children_map: BTreeMap<u64, Vec<TreeRow>>,
    entity_flags: BTreeMap<u64, EntityEditorFlags>,
}

impl Default for SceneHierarchyPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl SceneHierarchyPanel {
    /// 创建空的场景层级树面板状态。
    #[must_use]
    pub fn new() -> Self {
        Self {
            tree_state: TreeViewState::new(32.0),
            roots: Vec::new(),
            children_map: BTreeMap::new(),
            entity_flags: BTreeMap::new(),
        }
    }

    /// 从当前 [`World`] 按确定性顺序（`Entity::to_bits()` 升序）同步实体层级树与行尾动作图标。
    pub fn sync_from_world(&mut self, world: &World) {
        let entities = world.entities_sorted();
        let mut parent_to_children: BTreeMap<u64, Vec<Entity>> = BTreeMap::new();
        let mut root_entities = Vec::new();
        let mut alive_bits = BTreeMap::new();

        for entity in &entities {
            let bits = entity.to_bits().get();
            alive_bits.insert(bits, true);
            if let Ok(parent) = world.get::<Parent>(*entity) {
                let p_bits = parent.entity().to_bits().get();
                if world.is_alive(parent.entity()) {
                    parent_to_children.entry(p_bits).or_default().push(*entity);
                } else {
                    root_entities.push(*entity);
                }
            } else {
                root_entities.push(*entity);
            }
        }

        self.entity_flags
            .retain(|bits, _| alive_bits.contains_key(bits));
        for bits in alive_bits.keys() {
            self.entity_flags.entry(*bits).or_default();
        }

        let mut roots = Vec::with_capacity(root_entities.len());
        let mut children_map: BTreeMap<u64, Vec<TreeRow>> = BTreeMap::new();
        for root in root_entities {
            let root_bits = root.to_bits().get();
            let has_children = parent_to_children
                .get(&root_bits)
                .is_some_and(|list| !list.is_empty());
            roots.push(TreeRow::new(root_bits, 0, has_children));
            build_child_rows(root_bits, 1, &parent_to_children, &mut children_map);
        }

        self.roots = roots;
        self.children_map = children_map;

        let map_ref = &self.children_map;
        self.tree_state.rebuild(&self.roots, |id| {
            map_ref.get(&id).cloned().unwrap_or_default()
        });

        for entity in &entities {
            let bits = entity.to_bits().get();
            let label = world
                .get::<EntityName>(*entity)
                .ok()
                .map(|n| n.0.clone())
                .unwrap_or_else(|| format!("Entity {bits}"));
            self.tree_state.set_row_label(bits, label);
            let flags = self.entity_flags.get(&bits).copied().unwrap_or_default();
            self.tree_state
                .set_row_trailing_actions(bits, build_trailing_actions(flags));
        }
    }

    /// 展开或折叠指定实体分支。
    pub fn set_expanded(&mut self, entity_bits: u64, expanded: bool) {
        let map_ref = &self.children_map;
        self.tree_state
            .set_expanded(entity_bits, expanded, &self.roots, |id| {
                map_ref.get(&id).cloned().unwrap_or_default()
            });
    }

    /// 按修饰键（单选 / `Ctrl` 反选加选 / `Shift` 区间多选 / `Ctrl+Shift` 追加区间）选择实体。
    pub fn select_entity(&mut self, entity_bits: u64, modifiers: TreeSelectionModifiers) -> bool {
        self.tree_state
            .select_with_modifiers(entity_bits, modifiers)
    }

    /// 返回按树显示顺序排列的当前已选中实体编码位列表。
    #[must_use]
    pub fn selected_entities(&self) -> Vec<u64> {
        self.tree_state.selected_ids_ordered()
    }

    /// 返回当前已追踪的实体编辑态显隐/锁定标志。
    #[must_use]
    pub fn entity_flags(&self, entity_bits: u64) -> EntityEditorFlags {
        self.entity_flags
            .get(&entity_bits)
            .copied()
            .unwrap_or_default()
    }

    /// 处理行尾显隐/锁定图标点击，不改变树折叠态或选区。
    pub fn click_trailing_action(
        &mut self,
        entity_bits: u64,
        action_index: usize,
    ) -> Option<TreeHitClickOutcome> {
        let hit_node = tree_trailing_action_node(entity_bits, action_index);
        let map_ref = &self.children_map;
        let outcome = self.tree_state.handle_row_hit_click(
            hit_node,
            TreeSelectionModifiers::NONE,
            false,
            &self.roots,
            |id| map_ref.get(&id).cloned().unwrap_or_default(),
        );
        if let TreeHitClickOutcome::TrailingAction {
            occurrence_key,
            action_id,
        } = outcome
        {
            let flags = self.entity_flags.entry(occurrence_key).or_default();
            match action_id {
                HIERARCHY_ACTION_VISIBILITY => flags.visible = !flags.visible,
                HIERARCHY_ACTION_LOCK => flags.locked = !flags.locked,
                _ => {}
            }
            let updated = *flags;
            self.tree_state
                .set_row_trailing_actions(occurrence_key, build_trailing_actions(updated));
            return Some(outcome);
        }
        None
    }

    /// 取出并清空所有待处理的 [`TreeViewEvent`]。
    pub fn drain_events(&mut self) -> Vec<TreeViewEvent> {
        self.tree_state.drain_events()
    }

    /// 返回底层 [`TreeViewState`] 只读引用。
    #[must_use]
    pub const fn tree_state(&self) -> &TreeViewState {
        &self.tree_state
    }

    /// 彻底重置场景树选区与标记（PIE 零泄漏）。
    pub fn reset(&mut self) {
        self.tree_state = TreeViewState::new(32.0);
        self.roots.clear();
        self.children_map.clear();
        self.entity_flags.clear();
    }
}

fn build_child_rows(
    parent_bits: u64,
    depth: u16,
    parent_to_children: &BTreeMap<u64, Vec<Entity>>,
    out: &mut BTreeMap<u64, Vec<TreeRow>>,
) {
    let Some(children) = parent_to_children.get(&parent_bits) else {
        return;
    };
    let mut rows = Vec::with_capacity(children.len());
    for child in children {
        let child_bits = child.to_bits().get();
        let has_grand = parent_to_children
            .get(&child_bits)
            .is_some_and(|list| !list.is_empty());
        rows.push(TreeRow::new(child_bits, depth, has_grand));
        build_child_rows(child_bits, depth.saturating_add(1), parent_to_children, out);
    }
    out.insert(parent_bits, rows);
}

fn build_trailing_actions(flags: EntityEditorFlags) -> Vec<TreeRowAction> {
    let eye_icon = if flags.visible {
        FluentIcon::Eye
    } else {
        FluentIcon::EyeOff
    };
    vec![
        TreeRowAction::new(HIERARCHY_ACTION_VISIBILITY, eye_icon, "Toggle visibility")
            .with_active(flags.visible),
        TreeRowAction::new(HIERARCHY_ACTION_LOCK, FluentIcon::Lock, "Toggle lock")
            .with_active(flags.locked),
    ]
}

/// 单个属性网格行与 ECS 可检视字段之间的稳定绑定索引。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyRowBinding {
    /// 目标实体编码位。
    pub entity_bits: u64,
    /// 组件名。
    pub component: String,
    /// 字段名。
    pub field: String,
    /// 原始字段类型标签。
    pub kind: SnapshotFieldKind,
    /// 是否只读。
    pub read_only: bool,
}

/// 可写多轴属性面板（桥接 `unbound-ui` [`PropertyGridState`]、`#[derive(Inspectable)]` 与 [`SceneUndoManager`]）。
#[derive(Debug, Clone, Default)]
pub struct InspectorPropertyPanel {
    grid_state: PropertyGridState,
    bindings: Vec<Vec<PropertyRowBinding>>,
    next_drag_session_id: u64,
    active_drag_session_id: Option<u64>,
}

impl InspectorPropertyPanel {
    /// 创建空的属性检视面板状态。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回底层 [`PropertyGridState`] 只读引用。
    #[must_use]
    pub const fn grid_state(&self) -> &PropertyGridState {
        &self.grid_state
    }

    /// 返回底层 [`PropertyGridState`] 可变引用。
    #[must_use]
    pub fn grid_state_mut(&mut self) -> &mut PropertyGridState {
        &mut self.grid_state
    }

    /// 根据选中实体的全部已注册 `#[derive(Inspectable)]` 组件生成多轴 [`PropertyGridDesc`]。
    pub fn build_descriptor(
        &mut self,
        rect: Rect,
        world: &World,
        entity: Entity,
        registry: &InspectorComponentRegistry,
    ) -> Result<PropertyGridDesc, InspectorError> {
        let snapshot = registry.inspect_entity(world, entity)?;
        let mut sections = Vec::with_capacity(snapshot.components.len());
        self.bindings.clear();

        for comp in snapshot.components {
            let mut section = PropertySection::new(comp.name.clone());
            let mut row_bindings = Vec::with_capacity(comp.fields.len());
            for field in comp.fields {
                let prop_desc = field_snapshot_to_property_desc(&field);
                section = section.with_row(prop_desc);
                row_bindings.push(PropertyRowBinding {
                    entity_bits: snapshot.entity_bits,
                    component: comp.name.clone(),
                    field: field.name,
                    kind: field.kind,
                    read_only: field.read_only,
                });
            }
            sections.push(section);
            self.bindings.push(row_bindings);
        }

        Ok(PropertyGridDesc::new(rect, sections).with_label("Entity Inspector"))
    }

    /// 开始标量或多轴分量的拖拽微调会话（自动分配稳定 `drag_session_id` 供 Undo 拖拽合并）。
    pub fn begin_axis_scrub(
        &mut self,
        section: usize,
        row: usize,
        axis: Option<PropertyAxis>,
        initial_value: PropertyValue,
        start_x: f32,
        sensitivity: f64,
    ) -> bool {
        let started =
            self.grid_state
                .begin_scrub(section, row, axis, initial_value, start_x, sensitivity);
        if started {
            self.next_drag_session_id = self.next_drag_session_id.saturating_add(1);
            self.active_drag_session_id = Some(self.next_drag_session_id);
        }
        started
    }

    /// 更新拖拽微调预览并实时写回 [`World`]（同一拖拽会话内自动合并为单条 Undo 命令）。
    pub fn update_axis_scrub(
        &mut self,
        scene_id: &str,
        pointer_x: f32,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        undo: &mut SceneUndoManager,
    ) -> Result<Option<PropertyValue>, InspectorError> {
        let Some(next_value) = self.grid_state.update_scrub(pointer_x) else {
            return Ok(None);
        };
        self.apply_pending_events(scene_id, world, registry, undo)?;
        Ok(Some(next_value))
    }

    /// 提交当前拖拽微调事务并刷新最终状态到 [`World`] 与 [`SceneUndoManager`]。
    pub fn commit_axis_scrub(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        undo: &mut SceneUndoManager,
    ) -> Result<Option<PropertyValue>, InspectorError> {
        let committed = self.grid_state.commit_scrub();
        self.apply_pending_events(scene_id, world, registry, undo)?;
        self.active_drag_session_id = None;
        Ok(committed)
    }

    /// 取消当前拖拽微调并将初始值写回 [`World`]。
    pub fn cancel_axis_scrub(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        undo: &mut SceneUndoManager,
    ) -> Result<Option<PropertyValue>, InspectorError> {
        let restored = self.grid_state.cancel_scrub();
        self.apply_pending_events(scene_id, world, registry, undo)?;
        self.active_drag_session_id = None;
        Ok(restored)
    }

    /// 将 [`PropertyGridState`] 产生的编辑/预览/提交事件应用回 [`World`] 与 [`SceneUndoManager`]。
    pub fn apply_pending_events(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        undo: &mut SceneUndoManager,
    ) -> Result<usize, InspectorError> {
        let events = self.grid_state.drain_events();
        let mut applied = 0usize;
        let drag_id = self.active_drag_session_id;

        for event in events {
            match event {
                PropertyEditEvent::ValuePreview {
                    section,
                    row,
                    value,
                    ..
                } => {
                    if let Some(binding) = self.binding(section, row)
                        && !binding.read_only
                    {
                        let entity = find_entity_by_bits(world, binding.entity_bits).ok_or(
                            InspectorError::EntityNotFound {
                                entity_bits: binding.entity_bits,
                            },
                        )?;
                        let field_val = property_value_to_field_value(&value, binding.kind);
                        let merge_key = drag_id.map(|id| {
                            MergeKey::new(
                                binding.entity_bits,
                                binding.component.clone(),
                                binding.field.clone(),
                                id,
                            )
                        });
                        undo.apply_and_record(
                            scene_id,
                            world,
                            registry,
                            entity,
                            &binding.component,
                            &binding.field,
                            field_val,
                            merge_key,
                            format!("Edit {}.{}", binding.component, binding.field),
                        )?;
                        applied += 1;
                    }
                }
                PropertyEditEvent::Committed {
                    section,
                    row,
                    final_value,
                    ..
                } => {
                    if let Some(binding) = self.binding(section, row)
                        && !binding.read_only
                    {
                        let entity = find_entity_by_bits(world, binding.entity_bits).ok_or(
                            InspectorError::EntityNotFound {
                                entity_bits: binding.entity_bits,
                            },
                        )?;
                        let field_val = property_value_to_field_value(&final_value, binding.kind);
                        let merge_key = drag_id.map(|id| {
                            MergeKey::new(
                                binding.entity_bits,
                                binding.component.clone(),
                                binding.field.clone(),
                                id,
                            )
                        });
                        undo.apply_and_record(
                            scene_id,
                            world,
                            registry,
                            entity,
                            &binding.component,
                            &binding.field,
                            field_val,
                            merge_key,
                            format!("Commit {}.{}", binding.component, binding.field),
                        )?;
                        applied += 1;
                    }
                }
                PropertyEditEvent::Cancelled {
                    section,
                    row,
                    restored_value,
                    ..
                } => {
                    if let Some(binding) = self.binding(section, row)
                        && !binding.read_only
                    {
                        let entity = find_entity_by_bits(world, binding.entity_bits).ok_or(
                            InspectorError::EntityNotFound {
                                entity_bits: binding.entity_bits,
                            },
                        )?;
                        let field_val =
                            property_value_to_field_value(&restored_value, binding.kind);
                        let _ = registry.set_field(
                            world,
                            entity,
                            &binding.component,
                            &binding.field,
                            field_val,
                        )?;
                        applied += 1;
                    }
                }
                PropertyEditEvent::DragStarted { .. } => {}
            }
        }
        Ok(applied)
    }

    fn binding(&self, section: usize, row: usize) -> Option<&PropertyRowBinding> {
        self.bindings.get(section).and_then(|rows| rows.get(row))
    }

    /// 彻底重置属性面板状态（PIE 零泄漏）。
    pub fn reset(&mut self) {
        self.grid_state = PropertyGridState::new();
        self.bindings.clear();
        self.active_drag_session_id = None;
    }
}

fn field_snapshot_to_property_desc(field: &FieldSnapshot) -> PropertyDesc {
    let step = field.step.unwrap_or(0.1);
    let (value, kind) = match &field.value {
        SerializedFieldValue::Bool(v) => (PropertyValue::Bool(*v), PropertyKind::Bool),
        SerializedFieldValue::I32(v) => (
            PropertyValue::Number(f64::from(*v)),
            PropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::I64(v) => (
            PropertyValue::Number(*v as f64),
            PropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::U32(v) => (
            PropertyValue::Number(f64::from(*v)),
            PropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::U64(v) => (
            PropertyValue::Number(*v as f64),
            PropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::Usize(v) => (
            PropertyValue::Number(*v as f64),
            PropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::F32(v) => (
            PropertyValue::Number(f64::from(*v)),
            PropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::F64(v) => (
            PropertyValue::Number(*v),
            PropertyKind::Number {
                unit: String::new(),
            },
        ),
        SerializedFieldValue::String(v) => (PropertyValue::Text(v.clone()), PropertyKind::Text),
        SerializedFieldValue::Vec2([x, y]) => (
            PropertyValue::Vec2([f64::from(*x), f64::from(*y)]),
            PropertyKind::Vec2 {
                unit: String::new(),
                step,
            },
        ),
        SerializedFieldValue::Vec3([x, y, z]) => (
            PropertyValue::Vec3([f64::from(*x), f64::from(*y), f64::from(*z)]),
            PropertyKind::Vec3 {
                unit: String::new(),
                step,
            },
        ),
        SerializedFieldValue::Quat([x, y, z, w]) => (
            PropertyValue::Quat([f64::from(*x), f64::from(*y), f64::from(*z), f64::from(*w)]),
            PropertyKind::Quat { step_deg: step },
        ),
    };

    PropertyDesc::new(field.name.clone(), value)
        .with_kind(kind)
        .with_description(field.type_name.clone())
}

fn property_value_to_field_value(value: &PropertyValue, kind: SnapshotFieldKind) -> FieldValue {
    match (value, kind) {
        (PropertyValue::Bool(v), SnapshotFieldKind::Bool) => FieldValue::Bool(*v),
        (PropertyValue::Number(v), SnapshotFieldKind::I32) => FieldValue::I32(v.round() as i32),
        (PropertyValue::Number(v), SnapshotFieldKind::I64) => FieldValue::I64(v.round() as i64),
        (PropertyValue::Number(v), SnapshotFieldKind::U32) => {
            FieldValue::U32(v.max(0.0).round() as u32)
        }
        (PropertyValue::Number(v), SnapshotFieldKind::U64) => {
            FieldValue::U64(v.max(0.0).round() as u64)
        }
        (PropertyValue::Number(v), SnapshotFieldKind::Usize) => {
            FieldValue::Usize(v.max(0.0).round() as usize)
        }
        (PropertyValue::Number(v), SnapshotFieldKind::F32) => FieldValue::F32(*v as f32),
        (PropertyValue::Number(v), SnapshotFieldKind::F64) => FieldValue::F64(*v),
        (PropertyValue::Text(v), SnapshotFieldKind::String) => FieldValue::String(v.clone()),
        (PropertyValue::Vec2([x, y]), SnapshotFieldKind::Vec2) => {
            FieldValue::Vec2(CoreVec2::new(*x as f32, *y as f32))
        }
        (PropertyValue::Vec3([x, y, z]), SnapshotFieldKind::Vec3) => {
            FieldValue::Vec3(CoreVec3::new(*x as f32, *y as f32, *z as f32))
        }
        (PropertyValue::Quat([x, y, z, w]), SnapshotFieldKind::Quat) => {
            FieldValue::Quat(Quat::from_xyzw(*x as f32, *y as f32, *z as f32, *w as f32))
        }
        (PropertyValue::Text(v), _) => FieldValue::String(v.clone()),
        (PropertyValue::Number(v), _) => FieldValue::F64(*v),
        (PropertyValue::Bool(v), _) => FieldValue::Bool(*v),
        (PropertyValue::Color(v), _) => FieldValue::String(v.clone()),
        (PropertyValue::Vec2([x, y]), _) => FieldValue::Vec2(CoreVec2::new(*x as f32, *y as f32)),
        (PropertyValue::Vec3([x, y, z]), _) => {
            FieldValue::Vec3(CoreVec3::new(*x as f32, *y as f32, *z as f32))
        }
        (PropertyValue::Vec4([x, y, z, w]), _) => {
            FieldValue::Quat(Quat::from_xyzw(*x as f32, *y as f32, *z as f32, *w as f32))
        }
        (PropertyValue::Quat([x, y, z, w]), _) => {
            FieldValue::Quat(Quat::from_xyzw(*x as f32, *y as f32, *z as f32, *w as f32))
        }
    }
}

/// 编辑器默认停靠面板内容标识：场景层级树。
pub const DOCK_CONTENT_HIERARCHY: ContentId = ContentId(101);
/// 编辑器默认停靠面板内容标识：主 3D 视口。
pub const DOCK_CONTENT_VIEWPORT: ContentId = ContentId(102);
/// 编辑器默认停靠面板内容标识：属性检视面板。
pub const DOCK_CONTENT_INSPECTOR: ContentId = ContentId(103);
/// 编辑器默认停靠面板内容标识：诊断与控制台面板。
pub const DOCK_CONTENT_DIAGNOSTICS: ContentId = ContentId(104);

/// 编辑器停靠布局封装（基于 `unbound-ui` [`DockTree`] 序列化/反序列化往返协议）。
#[derive(Debug, Clone, PartialEq)]
pub struct EditorDockLayout {
    dock_tree: DockTree,
}

impl Default for EditorDockLayout {
    fn default() -> Self {
        Self::default_three_pane()
    }
}

impl EditorDockLayout {
    /// 构造默认三栏停靠外壳：左侧场景树（`0.22`）、中上部 3D 视口 + 下部诊断条（`0.54`）、右侧属性面板（`0.24`）。
    #[must_use]
    pub fn default_three_pane() -> Self {
        let hierarchy_group = LayoutNode::TabGroup(TabGroupNode::new(
            NodeId(1),
            vec![TabSlot::pinned_page(SlotId(11), DOCK_CONTENT_HIERARCHY)],
        ));
        let viewport_group = LayoutNode::TabGroup(TabGroupNode::new(
            NodeId(2),
            vec![TabSlot::pinned_page(SlotId(12), DOCK_CONTENT_VIEWPORT)],
        ));
        let diagnostics_group = LayoutNode::TabGroup(TabGroupNode::new(
            NodeId(3),
            vec![TabSlot::page(SlotId(13), DOCK_CONTENT_DIAGNOSTICS)],
        ));
        let center_column = LayoutNode::Split(SplitNode {
            id: NodeId(4),
            orientation: SplitOrientation::Vertical,
            children: vec![viewport_group, diagnostics_group],
            weights: vec![0.75, 0.25],
        });
        let inspector_group = LayoutNode::TabGroup(TabGroupNode::new(
            NodeId(5),
            vec![TabSlot::pinned_page(SlotId(14), DOCK_CONTENT_INSPECTOR)],
        ));
        let root = LayoutNode::Split(SplitNode {
            id: NodeId(6),
            orientation: SplitOrientation::Horizontal,
            children: vec![hierarchy_group, center_column, inspector_group],
            weights: vec![0.22, 0.54, 0.24],
        });
        Self {
            dock_tree: DockTree::new(root),
        }
    }

    /// 返回底层 [`DockTree`] 只读引用。
    #[must_use]
    pub const fn dock_tree(&self) -> &DockTree {
        &self.dock_tree
    }

    /// 序列化停靠树布局为 JSON 字符串。
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serde_json::to_string(&self.dock_tree).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// 从 JSON 字符串严格反序列化并校验停靠树布局。
    pub fn from_json(json: &str) -> Result<Self, InspectorError> {
        let dock_tree: DockTree =
            serde_json::from_str(json).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        dock_tree
            .validate(DEFAULT_DOCK_TREE_MAX_DEPTH)
            .map_err(|err| InspectorError::LayoutValidation {
                message: format!("{err:?}"),
            })?;
        Ok(Self { dock_tree })
    }

    /// 序列化停靠树布局为格式化 RON 字符串。
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(&self.dock_tree, config).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })
    }

    /// 从 RON 字符串严格反序列化并校验停靠树布局。
    pub fn from_ron(ron_text: &str) -> Result<Self, InspectorError> {
        let dock_tree: DockTree =
            ron::from_str(ron_text).map_err(|err| InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            })?;
        dock_tree
            .validate(DEFAULT_DOCK_TREE_MAX_DEPTH)
            .map_err(|err| InspectorError::LayoutValidation {
                message: format!("{err:?}"),
            })?;
        Ok(Self { dock_tree })
    }

    /// 严格还原为 [`LayoutNode`] 供布局求解或拓扑等价比对使用。
    pub fn to_layout_node(&self) -> Result<LayoutNode, InspectorError> {
        self.dock_tree
            .clone()
            .into_layout_node_strict(DEFAULT_DOCK_TREE_MAX_DEPTH)
            .map_err(|err| InspectorError::LayoutValidation {
                message: format!("{err:?}"),
            })
    }

    /// 判断两份停靠布局在给定权重容差下是否拓扑等价。
    pub fn is_topology_equivalent(
        &self,
        other: &Self,
        epsilon: f64,
    ) -> Result<bool, InspectorError> {
        let a = self.to_layout_node()?;
        let b = other.to_layout_node()?;
        Ok(DockTree::topology_equivalent(&a, &b, epsilon))
    }
}

/// 编辑器快捷键作用域路由器（封装 `unbound-ui` [`ShortcutScopeStack`] 与默认绑定集）。
#[derive(Debug, Clone)]
pub struct EditorShortcutRouter {
    stack: ShortcutScopeStack,
    bindings: Vec<ShortcutScopeBinding>,
}

impl Default for EditorShortcutRouter {
    fn default() -> Self {
        Self::with_default_bindings()
    }
}

impl EditorShortcutRouter {
    /// 创建预置全局/视口/场景树作用域绑定的快捷键路由器。
    #[must_use]
    pub fn with_default_bindings() -> Self {
        let bindings = vec![
            ShortcutScopeBinding::new(
                CommandId::new("editor.global.save"),
                "Save Scene",
                InputChord::character('s').with_ctrl(),
                ShortcutScopeKind::Global,
            ),
            ShortcutScopeBinding::new(
                CommandId::new("editor.global.undo"),
                "Undo",
                InputChord::character('z').with_ctrl(),
                ShortcutScopeKind::Global,
            ),
            ShortcutScopeBinding::new(
                CommandId::new("editor.global.redo"),
                "Redo",
                InputChord::character('y').with_ctrl(),
                ShortcutScopeKind::Global,
            ),
            ShortcutScopeBinding::new(
                CommandId::new(DEBUG_OVERLAY_TOGGLE_COMMAND_ID),
                "Toggle 3D Debug Overlay",
                DEFAULT_DEBUG_OVERLAY_HOTKEY,
                ShortcutScopeKind::Global,
            ),
            ShortcutScopeBinding::new(
                CommandId::new("editor.viewport.translate"),
                "Translate Gizmo",
                InputChord::character('w'),
                ShortcutScopeKind::Viewport,
            ),
            ShortcutScopeBinding::new(
                CommandId::new("editor.viewport.rotate"),
                "Rotate Gizmo",
                InputChord::character('e'),
                ShortcutScopeKind::Viewport,
            ),
            ShortcutScopeBinding::new(
                CommandId::new("editor.viewport.focus"),
                "Focus Selected",
                InputChord::character('f'),
                ShortcutScopeKind::Viewport,
            ),
            ShortcutScopeBinding::new(
                CommandId::new("editor.hierarchy.delete"),
                "Delete Entity",
                InputChord::character('x'),
                ShortcutScopeKind::panel("SceneHierarchy"),
            ),
        ];

        Self {
            stack: ShortcutScopeStack::new().with_scope(ShortcutScope::global()),
            bindings,
        }
    }

    /// 压入一层焦点作用域（如视口、场景树面板或文本输入焦点）。
    pub fn push_scope(&mut self, scope: ShortcutScope) {
        self.stack.push(scope);
    }

    /// 弹出栈顶作用域。
    pub fn pop_scope(&mut self) -> Option<ShortcutScope> {
        self.stack.pop()
    }

    /// 设置 IME 组合预编辑态。
    pub fn set_ime_preedit_active(&mut self, active: bool) {
        self.stack.set_ime_preedit_active(active);
    }

    /// 追加自定义作用域快捷键绑定。
    pub fn add_binding(&mut self, binding: ShortcutScopeBinding) {
        self.bindings.push(binding);
    }

    /// 按栈顶优先与文本输入裸键隔离规则仲裁输入和弦。
    #[must_use]
    pub fn dispatch(&self, chord: InputChord, phase: TriggerPhase) -> ShortcutDispatchOutcome {
        self.stack.resolve_chord(chord, phase, &self.bindings)
    }

    /// 重置作用域栈至仅保留全局作用域。
    pub fn reset(&mut self) {
        self.stack.clear();
        self.stack.push(ShortcutScope::global());
    }
}

/// 3D 视口停靠外壳与输入穿透仲裁器（封装 `unbound-ui` [`ViewportInputArbiter`] 与局部输入直通域）。
#[derive(Debug, Clone)]
pub struct EditorViewportShell {
    viewport_id: ViewportId,
    viewport_rect: Rect,
    arbiter: ViewportInputArbiter,
    overlays: Vec<ViewportOverlayRegion>,
    passthrough_scope_id: ScopeId,
    pie_passthrough_enabled: bool,
    viewport_focused: bool,
    pointer_in_viewport: bool,
}

impl Default for EditorViewportShell {
    fn default() -> Self {
        Self::new(ViewportId::new(1), Rect::new(260.0, 0.0, 760.0, 540.0))
    }
}

impl EditorViewportShell {
    /// PIE 视口局部输入直通域 `ScopeId` 派生域分离标签。
    const PIE_PASSTHROUGH_SCOPE_TAG: u64 = 0xED17_5049_0000_0000;

    /// 创建指定标识与逻辑矩形的 3D 视口外壳。
    #[must_use]
    pub fn new(viewport_id: ViewportId, viewport_rect: Rect) -> Self {
        let raw_scope = Self::PIE_PASSTHROUGH_SCOPE_TAG ^ viewport_id.raw();
        let scope_id = ScopeId::from_raw(if raw_scope == 0 { 1 } else { raw_scope });
        Self {
            viewport_id,
            viewport_rect,
            arbiter: ViewportInputArbiter::new(),
            overlays: Vec::new(),
            passthrough_scope_id: scope_id,
            pie_passthrough_enabled: false,
            viewport_focused: false,
            pointer_in_viewport: false,
        }
    }

    /// 返回当前 3D 视口标识。
    #[must_use]
    pub const fn viewport_id(&self) -> ViewportId {
        self.viewport_id
    }

    /// 返回绑定到当前视口的局部输入直通域 [`ScopeId`]。
    #[must_use]
    pub const fn passthrough_scope_id(&self) -> ScopeId {
        self.passthrough_scope_id
    }

    /// 返回当前是否已启用 PIE 视口局部输入直通域标记。
    #[must_use]
    pub const fn is_pie_passthrough_enabled(&self) -> bool {
        self.pie_passthrough_enabled
    }

    /// 切换 PIE 视口局部输入直通域标记；关闭时同步清理视口焦点、指针命中与按下锁定态。
    pub fn set_pie_passthrough_enabled(&mut self, enabled: bool) {
        self.pie_passthrough_enabled = enabled;
        if !enabled {
            self.viewport_focused = false;
            self.pointer_in_viewport = false;
            self.arbiter.reset();
        }
    }

    /// 返回视口当前是否持有键盘焦点。
    #[must_use]
    pub const fn is_viewport_focused(&self) -> bool {
        self.viewport_focused
    }

    /// 显式更新视口键盘焦点状态（例如焦点切入或离开侧边栏/属性面板/控制台时调用）。
    pub fn set_viewport_focused(&mut self, focused: bool) {
        self.viewport_focused = focused;
    }

    /// 返回指针当前是否落在视口内且未被遮挡覆盖层拦截。
    #[must_use]
    pub const fn is_pointer_in_viewport(&self) -> bool {
        self.pointer_in_viewport
    }

    /// 返回当前是否正在对 PIE 视口局部生效 `BareSurface` 输入直通规则。
    #[must_use]
    pub const fn is_bare_surface_passthrough_active(&self) -> bool {
        self.pie_passthrough_enabled && (self.viewport_focused || self.pointer_in_viewport)
    }

    /// 构造与当前 PIE 状态对齐的 [`FocusScope`]（PIE 激活时携带 `input_passthrough = true`）。
    #[must_use]
    pub const fn focus_scope(&self) -> FocusScope {
        FocusScope::new(self.passthrough_scope_id)
            .with_input_passthrough(self.pie_passthrough_enabled)
    }

    /// 在 [`ViewBuilder`] 中挂载视口作用域节点：PIE 期间自动包裹 `input_passthrough_scope`，
    /// 非 PIE 期间挂载普通 `focus_scope`，保持整窗 `HostProfile::DesktopApp` 不变。
    pub fn mount_viewport_scope(
        &self,
        view: &mut ViewBuilder<'_>,
        build: impl FnOnce(&mut ViewBuilder<'_>),
    ) {
        if self.pie_passthrough_enabled {
            view.input_passthrough_scope(self.passthrough_scope_id, build);
        } else {
            view.focus_scope(FocusScope::new(self.passthrough_scope_id), build);
        }
    }

    /// 更新 3D 视口逻辑矩形。
    pub fn set_viewport_rect(&mut self, rect: Rect) {
        self.viewport_rect = rect;
    }

    /// 替换叠加在 3D 视口上的覆盖层命中区域列表（支持 [`HitTest::Ignore`] 透明穿透）。
    pub fn set_overlays(&mut self, overlays: Vec<ViewportOverlayRegion>) {
        self.overlays = overlays;
    }

    /// 构造与当前视口匹配的 [`CustomViewportDesc`]。
    #[must_use]
    pub fn viewport_desc(&self) -> CustomViewportDesc<'static> {
        CustomViewportDesc::new(self.viewport_id).with_hit_test(HitTest::Hit)
    }

    /// 仲裁指针事件：决定送达 3D 视口还是被覆盖层工具栏吞噬（含 `swallowed_until_released` 锁定），
    /// 并同步更新视口局部直通域的指针命中与焦点状态。
    pub fn route_pointer(
        &mut self,
        pos: UiVec2,
        action: ViewportPointerAction,
    ) -> ViewportPointerOutcome {
        let desc = self.viewport_desc();
        let outcome =
            self.arbiter
                .route_pointer(pos, action, self.viewport_rect, &desc, &self.overlays);
        match outcome {
            ViewportPointerOutcome::DeliveredToViewport => {
                self.pointer_in_viewport = true;
                if matches!(action, ViewportPointerAction::Press) {
                    self.viewport_focused = true;
                }
            }
            ViewportPointerOutcome::SwallowedByOverlay { .. } | ViewportPointerOutcome::Ignored => {
                self.pointer_in_viewport = false;
                if matches!(
                    action,
                    ViewportPointerAction::Press | ViewportPointerAction::Cancel
                ) {
                    self.viewport_focused = false;
                }
            }
        }
        outcome
    }

    /// 仲裁滚轮事件。
    #[must_use]
    pub fn route_wheel(&self, pos: UiVec2) -> ViewportWheelOutcome {
        let desc = self.viewport_desc();
        self.arbiter
            .route_wheel(pos, self.viewport_rect, &desc, &self.overlays)
    }

    /// 仲裁滚轮事件并同步更新视口指针命中状态。
    pub fn route_wheel_and_sync(&mut self, pos: UiVec2) -> ViewportWheelOutcome {
        let outcome = self.route_wheel(pos);
        self.pointer_in_viewport =
            matches!(outcome, ViewportWheelOutcome::DeliveredToViewport { .. });
        outcome
    }

    /// 返回当前是否处于覆盖层按下归属锁定态。
    #[must_use]
    pub const fn is_swallowed_until_released(&self) -> bool {
        self.arbiter.is_swallowed_until_released()
    }

    /// 清空穿透锁定状态、局部直通开关与覆盖层列表（PIE 零泄漏）。
    pub fn reset(&mut self) {
        self.arbiter.reset();
        self.overlays.clear();
        self.pie_passthrough_enabled = false;
        self.viewport_focused = false;
        self.pointer_in_viewport = false;
    }
}

/// 第三层一体化轻量场景微调器完整骨架外壳。
#[derive(Debug)]
pub struct EditorShell {
    /// 编辑器整窗固定宿主形态（恒为 [`HostProfile::DesktopApp`]，进出 PIE 永不改写）。
    host_profile: HostProfile,
    /// 编辑器整窗宿主能力集（恒为 `DesktopApp`，由视口局部输入直通域隔离 PIE 输入）。
    host_capabilities: HostCapabilities,
    /// 当前活跃场景标识（用于按场景隔离 Undo/Redo）。
    pub active_scene_id: String,
    /// 场景层级树面板（多选 + 行尾显隐/锁定图标）。
    pub hierarchy: SceneHierarchyPanel,
    /// 可写多轴属性面板。
    pub property_panel: InspectorPropertyPanel,
    /// 停靠布局外壳（支持 `DockTree` JSON/RON 序列化往返）。
    pub dock_layout: EditorDockLayout,
    /// 快捷键作用域路由器。
    pub shortcuts: EditorShortcutRouter,
    /// 3D 视口输入穿透仲裁外壳。
    pub viewport: EditorViewportShell,
    /// 内嵌 3D 调试覆盖层状态（默认热键 `Ctrl+Shift+D`，支持覆写）。
    pub debug_overlay: DebugOverlayState,
    /// 按场景隔离的 Undo/Redo 管理器。
    pub undo: SceneUndoManager,
    /// 同进程双 `World` 快照 PIE 生命周期控制器。
    pub pie: PieSession,
}

impl Default for EditorShell {
    fn default() -> Self {
        Self {
            host_profile: HostProfile::DesktopApp,
            host_capabilities: HostCapabilities::desktop_app(),
            active_scene_id: String::new(),
            hierarchy: SceneHierarchyPanel::default(),
            property_panel: InspectorPropertyPanel::default(),
            dock_layout: EditorDockLayout::default(),
            shortcuts: EditorShortcutRouter::default(),
            viewport: EditorViewportShell::default(),
            debug_overlay: DebugOverlayState::default(),
            undo: SceneUndoManager::default(),
            pie: PieSession::default(),
        }
    }
}

impl EditorShell {
    /// 创建绑定到指定初始场景标识的轻量场景微调器外壳。
    #[must_use]
    pub fn new(active_scene_id: impl Into<String>) -> Self {
        Self {
            host_profile: HostProfile::DesktopApp,
            host_capabilities: HostCapabilities::desktop_app(),
            active_scene_id: active_scene_id.into(),
            hierarchy: SceneHierarchyPanel::new(),
            property_panel: InspectorPropertyPanel::new(),
            dock_layout: EditorDockLayout::default_three_pane(),
            shortcuts: EditorShortcutRouter::with_default_bindings(),
            viewport: EditorViewportShell::default(),
            debug_overlay: DebugOverlayState::new(),
            undo: SceneUndoManager::new(),
            pie: PieSession::new(),
        }
    }

    /// 返回编辑器整窗的宿主形态预设（恒为 [`HostProfile::DesktopApp`]）。
    #[must_use]
    pub const fn host_profile(&self) -> HostProfile {
        self.host_profile
    }

    /// 返回编辑器整窗的宿主能力集（进出 PIE 始终保持 `DesktopApp` 不变）。
    #[must_use]
    pub const fn host_capabilities(&self) -> HostCapabilities {
        self.host_capabilities
    }

    /// 彻底重置所有编辑器面板、视口锁定、调试层与 PIE 瞬态状态（保留默认布局与 `DesktopApp` 整窗能力）。
    pub fn reset(&mut self) {
        self.hierarchy.reset();
        self.property_panel.reset();
        self.dock_layout = EditorDockLayout::default_three_pane();
        self.shortcuts.reset();
        self.viewport.reset();
        self.debug_overlay.reset();
        self.undo.clear_all();
        self.pie.reset();
    }
}
