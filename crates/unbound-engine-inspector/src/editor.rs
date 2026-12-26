use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_3d_host::{HostDiagnosticsSnapshot, Viewport3DHostController};
use unbound_3d_render::render_graph::{PassChannelRemap, PassInspectionTarget};
use unbound_3d_ui::{DebugInspectorAction, Viewport3DDebugInspectorPanel};
use unbound_engine_assets::{AssetKind, ComponentRegistry};
use unbound_engine_core::{EngineApp, Entity, Parent, World};
use unbound_engine_persist::{
    CanonicalRonDocument, HotReloadPolicy, PrefabInstance, RonDiagnosticReport,
    SceneHotReloadOutcome, SceneHotReloader, SceneNode, SceneTransform,
};
use unbound_ui::app::{HostCapabilities, HostProfile, ViewBuilder};
use unbound_ui::icons::FluentIcon;
use unbound_ui::input::{CommandId, FocusScope, InputChord, ScopeId, TriggerPhase};
use unbound_ui::math::{Rect, Vec2 as UiVec2};
use unbound_ui::widgets::{
    ControlState, CustomViewportDesc, HitTest, PropertyAxis, PropertyEditEvent, PropertyGridDesc,
    PropertyGridState, PropertySection, PropertyValue, ShortcutDispatchOutcome, ShortcutScope,
    ShortcutScopeBinding, ShortcutScopeKind, ShortcutScopeStack, TreeHitClickOutcome, TreeRow,
    TreeRowAction, TreeSelectionModifiers, TreeViewEvent, TreeViewState, ViewportId,
    ViewportInputArbiter, ViewportOverlayRegion, ViewportPointerAction, ViewportPointerOutcome,
    ViewportWheelOutcome, WidgetOutput, tree_trailing_action_node,
};
use unbound_ui::workspace::{
    ContentId, DEFAULT_DOCK_TREE_MAX_DEPTH, DockTree, LayoutNode, NodeId, SlotId, SplitNode,
    SplitOrientation, TabGroupNode, TabSlot,
};

use crate::anim_graph_panel::AnimGraphPanel;
use crate::asset_browser::AssetBrowserPanel;
use crate::event_bp_panel::EventBlueprintPanel;
use crate::error::InspectorError;
use crate::overlay::{
    DEBUG_OVERLAY_TOGGLE_COMMAND_ID, DEFAULT_DEBUG_OVERLAY_HOTKEY, DebugOverlayState,
};
use crate::pie::{PieExitReport, PieParticipant, PieSession};
use crate::protocol::{
    R4InspectionViewState, R4RenderDiagnosticsSummary, R5FeatureStateSnapshot,
    R5RenderDiagnosticsSummary,
};
use crate::registry::{
    EntityName, EntityPersistentId, FieldSnapshot, InspectorComponentRegistry, SnapshotFieldKind,
};
use crate::scene_edit::{
    SceneEditCommand, SceneEditError, SceneEditSession, SceneMergeKey, SceneReloadOutcome,
    SceneSyncOutcome,
};
use crate::timeline::TimelinePanel;
#[allow(deprecated)]
use crate::undo::SceneUndoManager;
use crate::value_bridge::{
    field_snapshot_to_property_desc, ui_property_to_field_value_with_variants,
};

pub const HIERARCHY_ACTION_VISIBILITY: u32 = 1;

pub const HIERARCHY_ACTION_LOCK: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityEditorFlags {
    pub visible: bool,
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
    #[must_use]
    pub fn new() -> Self {
        Self {
            tree_state: TreeViewState::new(32.0),
            roots: Vec::new(),
            children_map: BTreeMap::new(),
            entity_flags: BTreeMap::new(),
        }
    }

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

    pub fn set_expanded(&mut self, entity_bits: u64, expanded: bool) {
        let map_ref = &self.children_map;
        self.tree_state
            .set_expanded(entity_bits, expanded, &self.roots, |id| {
                map_ref.get(&id).cloned().unwrap_or_default()
            });
    }

    pub fn select_entity(&mut self, entity_bits: u64, modifiers: TreeSelectionModifiers) -> bool {
        self.tree_state
            .select_with_modifiers(entity_bits, modifiers)
    }

    #[must_use]
    pub fn selected_entities(&self) -> Vec<u64> {
        self.tree_state.selected_ids_ordered()
    }

    #[must_use]
    pub fn entity_flags(&self, entity_bits: u64) -> EntityEditorFlags {
        self.entity_flags
            .get(&entity_bits)
            .copied()
            .unwrap_or_default()
    }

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

    pub fn drain_events(&mut self) -> Vec<TreeViewEvent> {
        self.tree_state.drain_events()
    }

    #[must_use]
    pub const fn tree_state(&self) -> &TreeViewState {
        &self.tree_state
    }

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyRowBinding {
    pub node_id: Option<String>,
    pub entity_bits: u64,
    pub component: String,
    pub field: String,
    pub kind: SnapshotFieldKind,
    pub read_only: bool,
    pub is_enum: bool,
}

#[derive(Debug, Clone, Default)]
pub struct InspectorPropertyPanel {
    grid_state: PropertyGridState,
    bindings: Vec<Vec<PropertyRowBinding>>,
    next_drag_session_id: u64,
    active_drag_session_id: Option<u64>,
}

impl InspectorPropertyPanel {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn grid_state(&self) -> &PropertyGridState {
        &self.grid_state
    }

    #[must_use]
    pub fn grid_state_mut(&mut self) -> &mut PropertyGridState {
        &mut self.grid_state
    }

    pub fn build_descriptor(
        &mut self,
        rect: Rect,
        world: &World,
        entity: Entity,
        registry: &InspectorComponentRegistry,
    ) -> Result<PropertyGridDesc, InspectorError> {
        let persistent_node_id = world
            .get::<EntityPersistentId>(entity)
            .ok()
            .map(|id| id.0.clone());
        self.build_descriptor_internal(rect, world, entity, persistent_node_id, registry)
    }

    pub fn build_descriptor_for_node(
        &mut self,
        rect: Rect,
        world: &World,
        session: &SceneEditSession,
        node_id: &str,
        registry: &InspectorComponentRegistry,
    ) -> Result<PropertyGridDesc, InspectorError> {
        let entity = session
            .entity_map()
            .resolve_entity(world, node_id)
            .ok_or_else(|| InspectorError::Serialization {
                format: "scene_edit",
                message: format!("scene node `{node_id}` is not mapped to a live entity"),
            })?;
        self.build_descriptor_internal(rect, world, entity, Some(node_id.to_owned()), registry)
    }

    fn build_descriptor_internal(
        &mut self,
        rect: Rect,
        world: &World,
        entity: Entity,
        node_id: Option<String>,
        registry: &InspectorComponentRegistry,
    ) -> Result<PropertyGridDesc, InspectorError> {
        let snapshot = registry.inspect_entity(world, entity)?;
        let mut sections = Vec::with_capacity(snapshot.components.len());
        self.bindings.clear();

        for comp in snapshot.components {
            let mut default_fields: Vec<FieldSnapshot> = Vec::new();
            let mut grouped_fields: BTreeMap<String, Vec<FieldSnapshot>> = BTreeMap::new();
            for field in comp.fields {
                if let Some(group_name) = field.group.clone() {
                    grouped_fields.entry(group_name).or_default().push(field);
                } else {
                    default_fields.push(field);
                }
            }

            if !default_fields.is_empty() || grouped_fields.is_empty() {
                let (section, row_bindings) = build_component_section(
                    comp.name.clone(),
                    &comp.name,
                    snapshot.entity_bits,
                    &node_id,
                    default_fields,
                )?;
                sections.push(section);
                self.bindings.push(row_bindings);
            }

            for (group_name, fields) in grouped_fields {
                let title = format!("{} / {}", comp.name, group_name);
                let (section, row_bindings) = build_component_section(
                    title,
                    &comp.name,
                    snapshot.entity_bits,
                    &node_id,
                    fields,
                )?;
                sections.push(section);
                self.bindings.push(row_bindings);
            }
        }

        Ok(PropertyGridDesc::new(rect, sections).with_label("Entity Inspector"))
    }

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

    pub fn update_axis_scrub(
        &mut self,
        pointer_x: f32,
        session: &mut SceneEditSession,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<Option<PropertyValue>, InspectorError> {
        let Some(next_value) = self.grid_state.update_scrub(pointer_x) else {
            return Ok(None);
        };
        let _ = self.apply_pending_events(session, world, registry, spawner)?;
        Ok(Some(next_value))
    }

    pub fn commit_axis_scrub(
        &mut self,
        session: &mut SceneEditSession,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<Option<PropertyValue>, InspectorError> {
        let committed = self.grid_state.commit_scrub();
        let _ = self.apply_pending_events(session, world, registry, spawner)?;
        self.active_drag_session_id = None;
        Ok(committed)
    }

    pub fn cancel_axis_scrub(
        &mut self,
        session: &mut SceneEditSession,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<Option<PropertyValue>, InspectorError> {
        let restored = self.grid_state.cancel_scrub();
        let _ = self.apply_pending_events(session, world, registry, spawner)?;
        self.active_drag_session_id = None;
        Ok(restored)
    }

    pub fn apply_pending_events(
        &mut self,
        session: &mut SceneEditSession,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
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
                    if let Some(binding) = self.binding(section, row).cloned()
                        && !binding.read_only
                    {
                        self.apply_binding_value(
                            &binding, &value, drag_id, session, world, registry, spawner,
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
                    if let Some(binding) = self.binding(section, row).cloned()
                        && !binding.read_only
                    {
                        self.apply_binding_value(
                            &binding,
                            &final_value,
                            drag_id,
                            session,
                            world,
                            registry,
                            spawner,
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
                    if let Some(binding) = self.binding(section, row).cloned()
                        && !binding.read_only
                    {
                        self.apply_binding_value(
                            &binding,
                            &restored_value,
                            drag_id,
                            session,
                            world,
                            registry,
                            spawner,
                        )?;
                        applied += 1;
                    }
                }
                PropertyEditEvent::DragStarted { .. } => {}
            }
        }
        Ok(applied)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_binding_value(
        &self,
        binding: &PropertyRowBinding,
        ui_value: &PropertyValue,
        drag_id: Option<u64>,
        session: &mut SceneEditSession,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<(), InspectorError> {
        let node_id = binding
            .node_id
            .clone()
            .or_else(|| {
                session
                    .entity_map()
                    .node_id(binding.entity_bits)
                    .map(ToOwned::to_owned)
            })
            .ok_or_else(|| InspectorError::Serialization {
                format: "scene_edit",
                message: format!(
                    "entity {} has no stable SceneEntityMap node_id binding",
                    binding.entity_bits
                ),
            })?;
        let enum_variants = registry.field_enum_variants(&binding.component, &binding.field);
        let field_val = ui_property_to_field_value_with_variants(
            ui_value,
            binding.kind,
            binding.is_enum,
            enum_variants,
        )
        .map_err(|err| InspectorError::Serialization {
            format: "value_bridge",
            message: err.to_string(),
        })?;
        let merge_key = drag_id.map(|id| {
            SceneMergeKey::new(
                node_id.clone(),
                binding.component.clone(),
                binding.field.clone(),
                id,
            )
        });
        let _ = session
            .apply_component_field_and_sync(
                &node_id,
                &binding.component,
                &binding.field,
                &field_val,
                merge_key,
                world,
                registry,
                spawner,
            )
            .map_err(|err| InspectorError::Serialization {
                format: "scene_edit",
                message: err.to_string(),
            })?;
        Ok(())
    }

    fn binding(&self, section: usize, row: usize) -> Option<&PropertyRowBinding> {
        self.bindings.get(section).and_then(|rows| rows.get(row))
    }

    pub fn reset(&mut self) {
        self.grid_state = PropertyGridState::new();
        self.bindings.clear();
        self.active_drag_session_id = None;
    }
}

fn build_component_section(
    section_title: String,
    component_name: &str,
    entity_bits: u64,
    node_id: &Option<String>,
    fields: Vec<FieldSnapshot>,
) -> Result<(PropertySection, Vec<PropertyRowBinding>), InspectorError> {
    let mut section = PropertySection::new(section_title);
    let mut row_bindings = Vec::with_capacity(fields.len());
    for field in fields {
        let is_enum = field.is_enum();
        let prop_desc = field_snapshot_to_property_desc(&field).map_err(|err| {
            InspectorError::Serialization {
                format: "value_bridge",
                message: err.to_string(),
            }
        })?;
        section = section.with_row(prop_desc);
        row_bindings.push(PropertyRowBinding {
            node_id: node_id.clone(),
            entity_bits,
            component: component_name.to_owned(),
            field: field.name,
            kind: field.kind,
            read_only: field.read_only,
            is_enum,
        });
    }
    Ok((section, row_bindings))
}

pub const DOCK_CONTENT_HIERARCHY: ContentId = ContentId(101);
pub const DOCK_CONTENT_VIEWPORT: ContentId = ContentId(102);
pub const DOCK_CONTENT_INSPECTOR: ContentId = ContentId(103);
pub const DOCK_CONTENT_DIAGNOSTICS: ContentId = ContentId(104);
pub const DOCK_CONTENT_ASSET_BROWSER: ContentId = ContentId(105);
pub const DOCK_CONTENT_TIMELINE: ContentId = ContentId(106);
pub const DOCK_CONTENT_ANIM_GRAPH: ContentId = ContentId(107);
pub const DOCK_CONTENT_EVENT_BLUEPRINT: ContentId = ContentId(108);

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
        let bottom_group = LayoutNode::TabGroup(TabGroupNode::new(
            NodeId(3),
            vec![
                TabSlot::page(SlotId(13), DOCK_CONTENT_DIAGNOSTICS),
                TabSlot::page(SlotId(15), DOCK_CONTENT_ASSET_BROWSER),
                TabSlot::page(SlotId(16), DOCK_CONTENT_TIMELINE),
                TabSlot::page(SlotId(17), DOCK_CONTENT_ANIM_GRAPH),
                TabSlot::page(SlotId(18), DOCK_CONTENT_EVENT_BLUEPRINT),
            ],
        ));
        let center_column = LayoutNode::Split(SplitNode {
            id: NodeId(4),
            orientation: SplitOrientation::Vertical,
            children: vec![viewport_group, bottom_group],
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

    #[must_use]
    pub const fn dock_tree(&self) -> &DockTree {
        &self.dock_tree
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        serde_json::to_string(&self.dock_tree).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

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

    pub fn to_layout_node(&self) -> Result<LayoutNode, InspectorError> {
        self.dock_tree
            .clone()
            .into_layout_node_strict(DEFAULT_DOCK_TREE_MAX_DEPTH)
            .map_err(|err| InspectorError::LayoutValidation {
                message: format!("{err:?}"),
            })
    }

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

    pub fn push_scope(&mut self, scope: ShortcutScope) {
        self.stack.push(scope);
    }

    pub fn pop_scope(&mut self) -> Option<ShortcutScope> {
        self.stack.pop()
    }

    pub fn set_ime_preedit_active(&mut self, active: bool) {
        self.stack.set_ime_preedit_active(active);
    }

    pub fn add_binding(&mut self, binding: ShortcutScopeBinding) {
        self.bindings.push(binding);
    }

    #[must_use]
    pub fn dispatch(&self, chord: InputChord, phase: TriggerPhase) -> ShortcutDispatchOutcome {
        self.stack.resolve_chord(chord, phase, &self.bindings)
    }

    pub fn reset(&mut self) {
        self.stack.clear();
        self.stack.push(ShortcutScope::global());
    }
}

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
    const PIE_PASSTHROUGH_SCOPE_TAG: u64 = 0xED17_5049_0000_0000;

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

    #[must_use]
    pub const fn viewport_id(&self) -> ViewportId {
        self.viewport_id
    }

    #[must_use]
    pub const fn passthrough_scope_id(&self) -> ScopeId {
        self.passthrough_scope_id
    }

    #[must_use]
    pub const fn is_pie_passthrough_enabled(&self) -> bool {
        self.pie_passthrough_enabled
    }

    pub fn set_pie_passthrough_enabled(&mut self, enabled: bool) {
        self.pie_passthrough_enabled = enabled;
        if !enabled {
            self.viewport_focused = false;
            self.pointer_in_viewport = false;
            self.arbiter.reset();
        }
    }

    #[must_use]
    pub const fn is_viewport_focused(&self) -> bool {
        self.viewport_focused
    }

    pub fn set_viewport_focused(&mut self, focused: bool) {
        self.viewport_focused = focused;
    }

    #[must_use]
    pub const fn is_pointer_in_viewport(&self) -> bool {
        self.pointer_in_viewport
    }

    #[must_use]
    pub const fn is_bare_surface_passthrough_active(&self) -> bool {
        self.pie_passthrough_enabled && (self.viewport_focused || self.pointer_in_viewport)
    }

    #[must_use]
    pub const fn focus_scope(&self) -> FocusScope {
        FocusScope::new(self.passthrough_scope_id)
            .with_input_passthrough(self.pie_passthrough_enabled)
    }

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

    pub fn set_viewport_rect(&mut self, rect: Rect) {
        self.viewport_rect = rect;
    }

    pub fn set_overlays(&mut self, overlays: Vec<ViewportOverlayRegion>) {
        self.overlays = overlays;
    }

    #[must_use]
    pub fn viewport_desc(&self) -> CustomViewportDesc<'static> {
        CustomViewportDesc::new(self.viewport_id).with_hit_test(HitTest::Hit)
    }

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

    #[must_use]
    pub fn route_wheel(&self, pos: UiVec2) -> ViewportWheelOutcome {
        let desc = self.viewport_desc();
        self.arbiter
            .route_wheel(pos, self.viewport_rect, &desc, &self.overlays)
    }

    pub fn route_wheel_and_sync(&mut self, pos: UiVec2) -> ViewportWheelOutcome {
        let outcome = self.route_wheel(pos);
        self.pointer_in_viewport =
            matches!(outcome, ViewportWheelOutcome::DeliveredToViewport { .. });
        outcome
    }

    #[must_use]
    pub const fn is_swallowed_until_released(&self) -> bool {
        self.arbiter.is_swallowed_until_released()
    }

    pub fn reset(&mut self) {
        self.arbiter.reset();
        self.overlays.clear();
        self.pie_passthrough_enabled = false;
        self.viewport_focused = false;
        self.pointer_in_viewport = false;
    }
}

#[derive(Debug)]
pub struct EditorShell {
    host_profile: HostProfile,
    host_capabilities: HostCapabilities,
    pub active_scene_id: String,
    pub hierarchy: SceneHierarchyPanel,
    pub property_panel: InspectorPropertyPanel,
    pub asset_browser: AssetBrowserPanel,
    pub timeline: TimelinePanel,
    pub anim_graph_panel: AnimGraphPanel,
    pub event_bp_panel: EventBlueprintPanel,
    pub dock_layout: EditorDockLayout,
    pub shortcuts: EditorShortcutRouter,
    pub viewport: EditorViewportShell,
    pub debug_overlay: DebugOverlayState,
    pub scene_session: Option<SceneEditSession>,
    scene_file_path: Option<PathBuf>,
    scene_hot_reloader: Option<SceneHotReloader>,
    scene_hot_reload_policy: HotReloadPolicy,
    last_hot_reload_diagnostics: Option<RonDiagnosticReport>,
    #[allow(deprecated)]
    pub(crate) undo: SceneUndoManager,
    pub pie: PieSession,
}

impl Default for EditorShell {
    fn default() -> Self {
        #[allow(deprecated)]
        let undo = SceneUndoManager::default();
        Self {
            host_profile: HostProfile::DesktopApp,
            host_capabilities: HostCapabilities::desktop_app(),
            active_scene_id: String::new(),
            hierarchy: SceneHierarchyPanel::default(),
            property_panel: InspectorPropertyPanel::default(),
            asset_browser: AssetBrowserPanel::default(),
            timeline: TimelinePanel::default(),
            anim_graph_panel: AnimGraphPanel::default(),
            event_bp_panel: EventBlueprintPanel::default(),
            dock_layout: EditorDockLayout::default(),
            shortcuts: EditorShortcutRouter::default(),
            viewport: EditorViewportShell::default(),
            debug_overlay: DebugOverlayState::default(),
            scene_session: None,
            scene_file_path: None,
            scene_hot_reloader: None,
            scene_hot_reload_policy: HotReloadPolicy::default(),
            last_hot_reload_diagnostics: None,
            undo,
            pie: PieSession::default(),
        }
    }
}

impl EditorShell {
    #[must_use]
    pub fn new(active_scene_id: impl Into<String>) -> Self {
        #[allow(deprecated)]
        let undo = SceneUndoManager::new();
        Self {
            host_profile: HostProfile::DesktopApp,
            host_capabilities: HostCapabilities::desktop_app(),
            active_scene_id: active_scene_id.into(),
            hierarchy: SceneHierarchyPanel::new(),
            property_panel: InspectorPropertyPanel::new(),
            asset_browser: AssetBrowserPanel::new(),
            timeline: TimelinePanel::new(),
            anim_graph_panel: AnimGraphPanel::new(),
            event_bp_panel: EventBlueprintPanel::new(),
            dock_layout: EditorDockLayout::default_three_pane(),
            shortcuts: EditorShortcutRouter::with_default_bindings(),
            viewport: EditorViewportShell::default(),
            debug_overlay: DebugOverlayState::new(),
            scene_session: None,
            scene_file_path: None,
            scene_hot_reloader: None,
            scene_hot_reload_policy: HotReloadPolicy::default(),
            last_hot_reload_diagnostics: None,
            undo,
            pie: PieSession::new(),
        }
    }

    pub fn set_scene_session(&mut self, session: SceneEditSession) {
        self.scene_session = Some(session);
        self.scene_hot_reloader = None;
        self.last_hot_reload_diagnostics = None;
    }

    #[must_use]
    pub const fn scene_session(&self) -> Option<&SceneEditSession> {
        self.scene_session.as_ref()
    }

    #[must_use]
    pub fn scene_session_mut(&mut self) -> Option<&mut SceneEditSession> {
        self.scene_session.as_mut()
    }

    pub fn bind_scene_file(
        &mut self,
        path: impl Into<PathBuf>,
        policy: HotReloadPolicy,
    ) -> Result<(), SceneEditError> {
        let path = path.into();
        let session =
            self.scene_session
                .as_ref()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("no active SceneEditSession bound to EditorShell"),
                })?;
        let reloader =
            SceneHotReloader::from_scene(session.document().clone(), policy).map_err(|err| {
                SceneEditError::InvalidArgument {
                    message: err.to_string(),
                }
            })?;
        self.scene_file_path = Some(path);
        self.scene_hot_reloader = Some(reloader);
        self.scene_hot_reload_policy = policy;
        self.last_hot_reload_diagnostics = None;
        Ok(())
    }

    #[must_use]
    pub fn scene_file_path(&self) -> Option<&Path> {
        self.scene_file_path.as_deref()
    }

    #[must_use]
    pub const fn scene_hot_reloader(&self) -> Option<&SceneHotReloader> {
        self.scene_hot_reloader.as_ref()
    }

    #[must_use]
    pub const fn last_hot_reload_diagnostics(&self) -> Option<&RonDiagnosticReport> {
        self.last_hot_reload_diagnostics.as_ref()
    }

    pub fn save_scene_atomic(&mut self) -> Result<CanonicalRonDocument, SceneEditError> {
        let path = self
            .scene_file_path
            .clone()
            .ok_or_else(|| SceneEditError::InvalidArgument {
                message: String::from("no scene file path bound to EditorShell"),
            })?;
        self.save_scene_atomic_to(&path)
    }

    pub fn save_scene_atomic_to(
        &mut self,
        path: &Path,
    ) -> Result<CanonicalRonDocument, SceneEditError> {
        if self.pie.is_playing() {
            return Err(SceneEditError::PieReadOnly);
        }
        let session =
            self.scene_session
                .as_mut()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("no active SceneEditSession bound to EditorShell"),
                })?;
        let saved = session.save_to_file_atomic(path)?;
        let reloader =
            SceneHotReloader::from_scene(session.document().clone(), self.scene_hot_reload_policy)
                .map_err(|err| SceneEditError::InvalidArgument {
                    message: err.to_string(),
                })?;
        self.scene_file_path = Some(path.to_path_buf());
        self.scene_hot_reloader = Some(reloader);
        self.last_hot_reload_diagnostics = None;
        Ok(saved)
    }

    pub fn poll_scene_hot_reload(
        &mut self,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneHotReloadOutcome, SceneEditError> {
        if self.pie.is_playing() {
            return Err(SceneEditError::PieReadOnly);
        }
        let path = self
            .scene_file_path
            .clone()
            .ok_or_else(|| SceneEditError::InvalidArgument {
                message: String::from("no scene file path bound to EditorShell"),
            })?;
        let session =
            self.scene_session
                .as_mut()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("no active SceneEditSession bound to EditorShell"),
                })?;
        if self.scene_hot_reloader.is_none() {
            let reloader = SceneHotReloader::from_scene(
                session.document().clone(),
                self.scene_hot_reload_policy,
            )
            .map_err(|err| SceneEditError::InvalidArgument {
                message: err.to_string(),
            })?;
            self.scene_hot_reloader = Some(reloader);
        }
        let reloader =
            self.scene_hot_reloader
                .as_mut()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("scene hot reloader unavailable"),
                })?;
        let outcome = reloader.reload_from_file(&path, Some(session.prefabs()));
        match &outcome {
            SceneHotReloadOutcome::Unchanged { .. } => {
                self.last_hot_reload_diagnostics = None;
            }
            SceneHotReloadOutcome::Reloaded { .. } => {
                let canonical = reloader.current().to_canonical_ron().map_err(|err| {
                    SceneEditError::InvalidArgument {
                        message: err.to_string(),
                    }
                })?;
                let _ = session.reload_from_ron_and_sync(
                    canonical.as_str(),
                    world,
                    inspector,
                    spawner,
                )?;
                self.hierarchy.sync_from_world(world);
                self.last_hot_reload_diagnostics = None;
            }
            SceneHotReloadOutcome::Rejected { diagnostics, .. } => {
                session.set_last_diagnostics(diagnostics.clone());
                self.last_hot_reload_diagnostics = Some(diagnostics.clone());
            }
        }
        Ok(outcome)
    }

    pub fn apply_scene_edit(
        &mut self,
        command: SceneEditCommand,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneSyncOutcome, SceneEditError> {
        if self.pie.is_playing() {
            return Err(SceneEditError::PieReadOnly);
        }
        let session =
            self.scene_session
                .as_mut()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("no active SceneEditSession bound to EditorShell"),
                })?;
        let outcome = session.apply_and_sync(command, world, inspector, spawner)?;
        self.hierarchy.sync_from_world(world);
        Ok(outcome)
    }

    pub fn instantiate_selected_prefab(
        &mut self,
        node_id: impl Into<String>,
        parent: Option<String>,
        transform: SceneTransform,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneSyncOutcome, SceneEditError> {
        if self.pie.is_playing() {
            return Err(SceneEditError::PieReadOnly);
        }
        let entry = self
            .asset_browser
            .selected_entry()
            .cloned()
            .ok_or_else(|| SceneEditError::InvalidArgument {
                message: String::from("no asset selected in AssetBrowserPanel"),
            })?;
        if entry.kind != AssetKind::Prefab {
            return Err(SceneEditError::InvalidArgument {
                message: format!(
                    "selected asset `{}` has kind {:?}, expected AssetKind::Prefab",
                    entry.path, entry.kind
                ),
            });
        }
        let (template_id, node_name) = {
            let session =
                self.scene_session
                    .as_ref()
                    .ok_or_else(|| SceneEditError::InvalidArgument {
                        message: String::from("no active SceneEditSession bound to EditorShell"),
                    })?;
            let prefabs = session.prefabs();
            let resolved_id = [
                Some(entry.path.as_str()),
                entry.path.strip_suffix(".prefab.ron"),
                entry.path.strip_suffix(".ron"),
            ]
            .into_iter()
            .flatten()
            .find(|candidate| prefabs.contains(candidate))
            .map(str::to_owned)
            .ok_or_else(|| SceneEditError::InvalidArgument {
                message: format!(
                    "selected prefab asset `{}` is not registered in SceneEditSession PrefabLibrary",
                    entry.path
                ),
            })?;
            let name = prefabs
                .get(&resolved_id)
                .filter(|tpl| !tpl.name.is_empty())
                .map_or_else(|| entry.display_name.clone(), |tpl| tpl.name.clone());
            (resolved_id, name)
        };
        let mut node = SceneNode::new(node_id, node_name);
        node.parent = parent;
        node.transform = transform;
        node.prefab = Some(PrefabInstance::new(template_id));
        self.apply_scene_edit(
            SceneEditCommand::InsertNode { node },
            world,
            inspector,
            spawner,
        )
    }

    pub fn undo_scene_edit(
        &mut self,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<Option<SceneSyncOutcome>, SceneEditError> {
        if self.pie.is_playing() {
            return Err(SceneEditError::PieReadOnly);
        }
        let session =
            self.scene_session
                .as_mut()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("no active SceneEditSession bound to EditorShell"),
                })?;
        let outcome = session.undo_and_sync(world, inspector, spawner)?;
        if outcome.is_some() {
            self.hierarchy.sync_from_world(world);
        }
        Ok(outcome)
    }

    pub fn redo_scene_edit(
        &mut self,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<Option<SceneSyncOutcome>, SceneEditError> {
        if self.pie.is_playing() {
            return Err(SceneEditError::PieReadOnly);
        }
        let session =
            self.scene_session
                .as_mut()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("no active SceneEditSession bound to EditorShell"),
                })?;
        let outcome = session.redo_and_sync(world, inspector, spawner)?;
        if outcome.is_some() {
            self.hierarchy.sync_from_world(world);
        }
        Ok(outcome)
    }

    pub fn reload_scene_ron(
        &mut self,
        ron_str: &str,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneReloadOutcome, SceneEditError> {
        if self.pie.is_playing() {
            return Err(SceneEditError::PieReadOnly);
        }
        let session =
            self.scene_session
                .as_mut()
                .ok_or_else(|| SceneEditError::InvalidArgument {
                    message: String::from("no active SceneEditSession bound to EditorShell"),
                })?;
        let outcome = session.reload_from_ron_and_sync(ron_str, world, inspector, spawner)?;
        self.hierarchy.sync_from_world(world);
        Ok(outcome)
    }

    pub fn enter_pie_session(
        &mut self,
        editing_app: &EngineApp,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
        participants: &mut [&mut dyn PieParticipant],
    ) -> Result<EngineApp, InspectorError> {
        let undo_len = self
            .scene_session
            .as_ref()
            .map_or(0, SceneEditSession::undo_len);
        let play_app = self
            .pie
            .enter(editing_app, inspector, spawner, participants, undo_len)?;
        self.viewport.set_pie_passthrough_enabled(true);
        Ok(play_app)
    }

    pub fn exit_pie_session(
        &mut self,
        editing_app: &mut EngineApp,
        play_app: EngineApp,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
        participants: &mut [&mut dyn PieParticipant],
    ) -> Result<PieExitReport, InspectorError> {
        let undo_len = self
            .scene_session
            .as_ref()
            .map_or(0, SceneEditSession::undo_len);
        let report = self.pie.exit(
            editing_app,
            play_app,
            inspector,
            spawner,
            participants,
            undo_len,
        )?;
        self.viewport.set_pie_passthrough_enabled(false);
        if let Some(session) = self.scene_session.as_mut() {
            let _ = session
                .restore_world_after_pie(editing_app.world_mut(), inspector, spawner)
                .map_err(|err| InspectorError::Serialization {
                    format: "scene_edit",
                    message: err.to_string(),
                })?;
            self.hierarchy.sync_from_world(editing_app.world());
        }
        Ok(report)
    }

    #[must_use]
    pub const fn host_profile(&self) -> HostProfile {
        self.host_profile
    }

    #[must_use]
    pub const fn host_capabilities(&self) -> HostCapabilities {
        self.host_capabilities
    }

    #[must_use]
    pub const fn debug_inspector_panel(&self) -> &Viewport3DDebugInspectorPanel {
        self.debug_overlay.viewport_debug_panel()
    }

    #[must_use]
    pub fn debug_inspector_panel_mut(&mut self) -> &mut Viewport3DDebugInspectorPanel {
        self.debug_overlay.viewport_debug_panel_mut()
    }

    pub fn sync_debug_inspector(&mut self, host: &Viewport3DHostController) {
        self.debug_overlay.sync_viewport_debug_panel(host);
    }

    pub fn apply_debug_inspector_action(
        &mut self,
        action: &DebugInspectorAction,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.debug_overlay.apply_viewport_debug_action(action, host)
    }

    pub fn handle_debug_inspector_hit(
        &mut self,
        base_node_id: u64,
        hit_node_id: u64,
        host: &Viewport3DHostController,
    ) -> Option<DebugInspectorAction> {
        self.debug_overlay
            .handle_viewport_debug_hit(base_node_id, hit_node_id, host)
    }

    #[must_use]
    pub fn emit_debug_inspector_panel(
        &self,
        node_id: u64,
        rect: Rect,
        state: ControlState,
    ) -> WidgetOutput {
        self.debug_overlay
            .emit_viewport_debug_panel(node_id, rect, state)
    }

    #[must_use]
    pub const fn debug_inspection_mip_level(&self) -> u32 {
        self.debug_overlay.inspection_mip_level()
    }

    pub fn set_debug_inspection_mip_level(
        &mut self,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.debug_overlay.set_inspection_mip_level(mip_level, host)
    }

    #[must_use]
    pub const fn debug_inspection_remap_override(&self) -> Option<PassChannelRemap> {
        self.debug_overlay.inspection_remap_override()
    }

    pub fn set_debug_inspection_remap_override(
        &mut self,
        remap: Option<PassChannelRemap>,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.debug_overlay
            .set_inspection_remap_override(remap, host)
    }

    pub fn set_debug_pass_inspection(
        &mut self,
        target: Option<PassInspectionTarget>,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.debug_overlay.set_pass_inspection_target(target, host)
    }

    pub fn inspect_octahedral_normal(
        &mut self,
        pass_name: impl Into<String>,
        canvas_name: impl Into<String>,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.debug_overlay
            .inspect_octahedral_normal(pass_name, canvas_name, mip_level, host)
    }

    pub fn inspect_hiz_mip(
        &mut self,
        pass_name: impl Into<String>,
        canvas_name: impl Into<String>,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.debug_overlay
            .inspect_hiz_mip(pass_name, canvas_name, mip_level, host)
    }

    #[must_use]
    pub const fn active_debug_inspection(&self) -> Option<&R4InspectionViewState> {
        self.debug_overlay.active_inspection()
    }

    #[must_use]
    pub const fn debug_host_diagnostics(&self) -> Option<&HostDiagnosticsSnapshot> {
        self.debug_overlay.host_diagnostics()
    }

    #[must_use]
    pub fn r4_diagnostics_summary(&self) -> R4RenderDiagnosticsSummary {
        self.debug_overlay.r4_diagnostics_summary()
    }

    pub fn set_r5_feature_state(&mut self, state: R5FeatureStateSnapshot) {
        self.debug_overlay.set_r5_feature_state(state);
    }

    #[must_use]
    pub fn r5_diagnostics_summary(&self) -> R5RenderDiagnosticsSummary {
        self.debug_overlay.r5_diagnostics_summary()
    }

    pub fn sync_graph_panels_with_timeline(&mut self) {
        let _ = self.anim_graph_panel.sync_with_timeline(&self.timeline);
        let _ = self.event_bp_panel.sync_with_timeline(&self.timeline);
    }

    pub fn reset(&mut self) {
        self.hierarchy.reset();
        self.property_panel.reset();
        self.asset_browser.reset();
        self.timeline.reset();
        self.anim_graph_panel.reset();
        self.event_bp_panel.reset();
        self.dock_layout = EditorDockLayout::default_three_pane();
        self.shortcuts.reset();
        self.viewport.reset();
        self.debug_overlay.reset();
        self.scene_session = None;
        self.scene_file_path = None;
        self.scene_hot_reloader = None;
        self.last_hot_reload_diagnostics = None;
        self.undo.clear_all();
        self.pie.reset();
    }
}

#[cfg(test)]
mod r3_debug_panel_tests {
    use unbound_3d_host::Viewport3DHostController;
    use unbound_3d_ui::{DEBUG_INSPECTOR_DEFAULT_WIDTH, DebugInspectorAction, DebugInspectorPart};
    use unbound_ui::math::Rect;
    use unbound_ui::widgets::{ControlState, ViewportId};

    use super::EditorShell;

    #[test]
    fn editor_shell_mounts_upstream_viewport_3d_debug_inspector_panel_directly() {
        let host = Viewport3DHostController::new(ViewportId::new(216));
        let mut shell = EditorShell::new("lookdev_r3_scene");

        shell.sync_debug_inspector(&host);
        assert!(!shell.debug_inspector_panel().buffer_options.is_empty());
        assert!(shell.debug_inspector_panel().buffer_options[0].is_beauty());

        let base_id = 42_000_u64;
        let rect = Rect::new(0.0, 0.0, DEBUG_INSPECTOR_DEFAULT_WIDTH, 320.0);
        let out = shell.emit_debug_inspector_panel(base_id, rect, ControlState::default());
        assert!(!out.primitives.is_empty());
        assert!(out.hit.is_some());
        assert!(!out.sub_hits.is_empty());

        let toggle_action = shell.handle_debug_inspector_hit(
            base_id,
            DebugInspectorPart::LayerToggle(0).hit_node(base_id),
            &host,
        );
        assert!(matches!(
            toggle_action,
            Some(DebugInspectorAction::ToggleLayerBit { bit_index: 0, .. })
        ));
        assert_eq!(
            host.debug_layer_visibility_mask(),
            shell.debug_inspector_panel().layer_visibility_mask
        );

        let all_action = shell.handle_debug_inspector_hit(
            base_id,
            DebugInspectorPart::LayerAllButton.hit_node(base_id),
            &host,
        );
        assert_eq!(all_action, Some(DebugInspectorAction::ShowAllLayers));
        assert_eq!(
            host.debug_layer_visibility_mask(),
            shell.debug_inspector_panel().layer_visibility_mask
        );

        shell.debug_inspector_panel_mut().dropdown_open = true;
        shell.reset();
        assert!(!shell.debug_inspector_panel().dropdown_open);
        assert_eq!(shell.debug_inspector_panel().selected_buffer_index, 0);
    }
}
