use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    ComponentData as AssetComponentData, ComponentRegistry, LocalId, ResolvedEntity,
    ResolvedScene as AssetResolvedScene,
};
use unbound_engine_core::{Entity, FieldValue, Quat, Transform, Vec3, World};
use unbound_engine_persist::{
    CanonicalRonDocument, ComponentData, ComponentOverride, FieldOverride, PersistError,
    PrefabLibrary, PrefabTemplate, PropertyValue, ResolvedScene, RonDiagnostic,
    RonDiagnosticReport, SceneDocument, SceneNode, SceneTransform, atomic_write_ron_file,
    diagnose_persist_error,
};

use crate::registry::{
    EntityName, EntityPersistentId, InspectorComponentRegistry, find_entity_by_bits,
};
use crate::value_bridge::{
    field_value_to_persist, field_value_to_serialized, persist_to_field_value,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SceneMergeKey {
    pub node_id: String,
    pub component: String,
    pub field: String,
    pub drag_session_id: u64,
}

impl SceneMergeKey {
    #[must_use]
    pub fn new(
        node_id: impl Into<String>,
        component: impl Into<String>,
        field: impl Into<String>,
        drag_session_id: u64,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            component: component.into(),
            field: field.into(),
            drag_session_id,
        }
    }

    #[must_use]
    pub fn to_canonical_key(&self) -> String {
        format!(
            "{}::{}::{}::{}",
            self.node_id, self.component, self.field, self.drag_session_id
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneEntityMap {
    node_to_bits: BTreeMap<String, u64>,
    bits_to_node: BTreeMap<u64, String>,
}

impl SceneEntityMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.node_to_bits.clear();
        self.bits_to_node.clear();
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.node_to_bits.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.node_to_bits.is_empty()
    }

    pub fn bind(&mut self, node_id: impl Into<String>, entity: Entity) {
        let node_id = node_id.into();
        let bits = entity.to_bits().get();
        if let Some(prev_bits) = self.node_to_bits.insert(node_id.clone(), bits)
            && prev_bits != bits
        {
            self.bits_to_node.remove(&prev_bits);
        }
        if let Some(prev_node) = self.bits_to_node.insert(bits, node_id.clone())
            && prev_node != node_id
        {
            self.node_to_bits.remove(&prev_node);
        }
    }

    pub fn unbind_node(&mut self, node_id: &str) -> Option<u64> {
        let bits = self.node_to_bits.remove(node_id)?;
        self.bits_to_node.remove(&bits);
        Some(bits)
    }

    pub fn unbind_entity_bits(&mut self, entity_bits: u64) -> Option<String> {
        let node_id = self.bits_to_node.remove(&entity_bits)?;
        self.node_to_bits.remove(&node_id);
        Some(node_id)
    }

    #[must_use]
    pub fn entity_bits(&self, node_id: &str) -> Option<u64> {
        self.node_to_bits.get(node_id).copied()
    }

    #[must_use]
    pub fn node_id(&self, entity_bits: u64) -> Option<&str> {
        self.bits_to_node.get(&entity_bits).map(String::as_str)
    }

    #[must_use]
    pub fn resolve_entity(&self, world: &World, node_id: &str) -> Option<Entity> {
        let bits = self.entity_bits(node_id)?;
        find_entity_by_bits(world, bits)
    }

    #[must_use]
    pub fn node_ids(&self) -> Vec<&str> {
        self.node_to_bits.keys().map(String::as_str).collect()
    }

    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, u64> {
        &self.node_to_bits
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SceneSyncMode {
    Incremental,
    Rematerialized,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneSyncOutcome {
    pub mode: SceneSyncMode,
    pub canonical: CanonicalRonDocument,
    pub synced_nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SceneEditError {
    NodeNotFound {
        node_id: String,
    },
    DuplicateNodeId {
        node_id: String,
    },
    NodeHasNoPrefab {
        node_id: String,
    },
    NodeHasChildren {
        node_id: String,
        children: Vec<String>,
    },
    InvalidArgument {
        message: String,
    },
    RonDiagnostics(RonDiagnosticReport),
    Encode(String),
    WorldSync {
        message: String,
    },
    PieReadOnly,
}

impl fmt::Display for SceneEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NodeNotFound { node_id } => write!(f, "scene node `{node_id}` does not exist"),
            Self::DuplicateNodeId { node_id } => {
                write!(f, "scene node `{node_id}` already exists")
            }
            Self::NodeHasNoPrefab { node_id } => {
                write!(f, "scene node `{node_id}` is not a prefab instance")
            }
            Self::NodeHasChildren { node_id, children } => write!(
                f,
                "cannot remove scene node `{node_id}` while children reference it: {}",
                children.join(", ")
            ),
            Self::InvalidArgument { message } => write!(f, "invalid scene edit: {message}"),
            Self::RonDiagnostics(report) => write!(f, "{report}"),
            Self::Encode(message) => write!(f, "canonical RON encode failed: {message}"),
            Self::WorldSync { message } => write!(f, "scene world sync failed: {message}"),
            Self::PieReadOnly => write!(
                f,
                "cannot mutate Edit Mode SceneEditSession while PIE play session is active"
            ),
        }
    }
}

impl std::error::Error for SceneEditError {}

impl From<RonDiagnosticReport> for SceneEditError {
    fn from(value: RonDiagnosticReport) -> Self {
        Self::RonDiagnostics(value)
    }
}

impl From<PersistError> for SceneEditError {
    fn from(value: PersistError) -> Self {
        Self::Encode(value.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SceneEditCommand {
    SetNodeTransform {
        node_id: String,
        transform: SceneTransform,
        merge_key: Option<String>,
    },
    SetComponentField {
        node_id: String,
        component: String,
        field: String,
        value: Option<PropertyValue>,
        merge_key: Option<String>,
    },
    SetPrefabOverride {
        node_id: String,
        component: String,
        override_entry: ComponentOverride,
        merge_key: Option<String>,
    },
    ResetPrefabOverride {
        node_id: String,
        component: Option<String>,
    },
    InsertNode {
        node: SceneNode,
    },
    RemoveNode {
        node_id: String,
    },
    ApplyExternalRon {
        ron_source: String,
    },
}

impl SceneEditCommand {
    #[must_use]
    pub fn set_node_transform(
        node_id: impl Into<String>,
        transform: SceneTransform,
        merge_key: Option<SceneMergeKey>,
    ) -> Self {
        Self::SetNodeTransform {
            node_id: node_id.into(),
            transform,
            merge_key: merge_key.map(|k| k.to_canonical_key()),
        }
    }

    #[must_use]
    pub fn set_component_field(
        node_id: impl Into<String>,
        component: impl Into<String>,
        field: impl Into<String>,
        value: Option<PropertyValue>,
        merge_key: Option<SceneMergeKey>,
    ) -> Self {
        Self::SetComponentField {
            node_id: node_id.into(),
            component: component.into(),
            field: field.into(),
            value,
            merge_key: merge_key.map(|k| k.to_canonical_key()),
        }
    }

    #[must_use]
    pub fn merge_key(&self) -> Option<&str> {
        match self {
            Self::SetNodeTransform { merge_key, .. }
            | Self::SetComponentField { merge_key, .. }
            | Self::SetPrefabOverride { merge_key, .. } => merge_key.as_deref(),
            Self::ResetPrefabOverride { .. }
            | Self::InsertNode { .. }
            | Self::RemoveNode { .. }
            | Self::ApplyExternalRon { .. } => None,
        }
    }

    #[must_use]
    pub fn affected_node_id(&self) -> Option<&str> {
        match self {
            Self::SetNodeTransform { node_id, .. }
            | Self::SetComponentField { node_id, .. }
            | Self::SetPrefabOverride { node_id, .. }
            | Self::ResetPrefabOverride { node_id, .. }
            | Self::RemoveNode { node_id } => Some(node_id.as_str()),
            Self::InsertNode { node } => Some(node.id.as_str()),
            Self::ApplyExternalRon { .. } => None,
        }
    }

    #[must_use]
    pub const fn is_structural(&self) -> bool {
        matches!(
            self,
            Self::InsertNode { .. }
                | Self::RemoveNode { .. }
                | Self::ApplyExternalRon { .. }
                | Self::SetPrefabOverride { .. }
                | Self::ResetPrefabOverride { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SceneReloadOutcome {
    Reloaded { canonical: CanonicalRonDocument },
    Unchanged { canonical: CanonicalRonDocument },
}

#[derive(Debug, Clone, PartialEq)]
struct SceneUndoEntry {
    command: SceneEditCommand,
    merge_key: Option<String>,
    before: SceneDocument,
    after: SceneDocument,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SceneEditSession {
    context: String,
    document: SceneDocument,
    prefabs: PrefabLibrary,
    baseline_ron: CanonicalRonDocument,
    dirty: bool,
    last_diagnostics: RonDiagnosticReport,
    undo_stack: Vec<SceneUndoEntry>,
    redo_stack: Vec<SceneUndoEntry>,
    entity_map: SceneEntityMap,
}

impl SceneEditSession {
    pub fn new(
        context: impl Into<String>,
        document: SceneDocument,
        prefabs: PrefabLibrary,
    ) -> Result<Self, SceneEditError> {
        let context = context.into();
        let mut report = prefabs.validate(&context);
        report.extend(document.validate(&context, None, Some(&prefabs)));
        if report.has_errors() {
            return Err(SceneEditError::RonDiagnostics(report));
        }
        let baseline_ron = document.to_canonical_ron()?;
        Ok(Self {
            context,
            document,
            prefabs,
            baseline_ron,
            dirty: false,
            last_diagnostics: RonDiagnosticReport::new(),
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            entity_map: SceneEntityMap::new(),
        })
    }

    pub fn from_ron_str(
        context: impl Into<String>,
        ron_str: &str,
        prefabs: PrefabLibrary,
    ) -> Result<Self, SceneEditError> {
        let context = context.into();
        let prefab_report = prefabs.validate(&context);
        if prefab_report.has_errors() {
            return Err(SceneEditError::RonDiagnostics(prefab_report));
        }
        let document = SceneDocument::from_ron_str(ron_str, &context, Some(&prefabs))?;
        let baseline_ron = document.to_canonical_ron()?;
        Ok(Self {
            context,
            document,
            prefabs,
            baseline_ron,
            dirty: false,
            last_diagnostics: RonDiagnosticReport::new(),
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            entity_map: SceneEntityMap::new(),
        })
    }

    #[must_use]
    pub fn context(&self) -> &str {
        &self.context
    }

    #[must_use]
    pub const fn document(&self) -> &SceneDocument {
        &self.document
    }

    #[must_use]
    pub const fn prefabs(&self) -> &PrefabLibrary {
        &self.prefabs
    }

    #[must_use]
    pub fn prefabs_mut(&mut self) -> &mut PrefabLibrary {
        &mut self.prefabs
    }

    #[must_use]
    pub const fn baseline_ron(&self) -> &CanonicalRonDocument {
        &self.baseline_ron
    }

    #[must_use]
    pub const fn entity_map(&self) -> &SceneEntityMap {
        &self.entity_map
    }

    #[must_use]
    pub fn entity_map_mut(&mut self) -> &mut SceneEntityMap {
        &mut self.entity_map
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub const fn last_diagnostics(&self) -> &RonDiagnosticReport {
        &self.last_diagnostics
    }

    pub fn set_last_diagnostics(&mut self, diagnostics: RonDiagnosticReport) {
        self.last_diagnostics = diagnostics;
    }

    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    #[must_use]
    pub fn redo_len(&self) -> usize {
        self.redo_stack.len()
    }

    #[must_use]
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    #[must_use]
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    pub fn resolve_scene(&self) -> Result<ResolvedScene, RonDiagnosticReport> {
        self.document
            .resolve_with_prefabs(&self.context, &self.prefabs)
    }

    pub fn export_canonical_ron(&self) -> Result<CanonicalRonDocument, SceneEditError> {
        Ok(self.document.to_canonical_ron()?)
    }

    pub fn save_and_update_baseline(&mut self) -> Result<CanonicalRonDocument, SceneEditError> {
        let canonical = self.document.to_canonical_ron()?;
        self.baseline_ron = canonical.clone();
        self.dirty = false;
        self.last_diagnostics = RonDiagnosticReport::new();
        Ok(canonical)
    }

    pub fn save_to_file_atomic(
        &mut self,
        path: &Path,
    ) -> Result<CanonicalRonDocument, SceneEditError> {
        let canonical = atomic_write_ron_file(path, &self.document)?;
        self.baseline_ron = canonical.clone();
        self.dirty = false;
        self.last_diagnostics = RonDiagnosticReport::new();
        Ok(canonical)
    }

    pub fn apply(
        &mut self,
        command: SceneEditCommand,
    ) -> Result<CanonicalRonDocument, SceneEditError> {
        self.apply_command(command)
    }

    pub fn apply_field_value(
        &mut self,
        node_id: &str,
        component: &str,
        field: &str,
        value: &FieldValue,
        merge_key: Option<SceneMergeKey>,
    ) -> Result<CanonicalRonDocument, SceneEditError> {
        let persist_value =
            field_value_to_persist(value).map_err(|err| SceneEditError::InvalidArgument {
                message: err.to_string(),
            })?;
        self.apply_command(SceneEditCommand::set_component_field(
            node_id,
            component,
            field,
            Some(persist_value),
            merge_key,
        ))
    }

    pub fn apply_command(
        &mut self,
        command: SceneEditCommand,
    ) -> Result<CanonicalRonDocument, SceneEditError> {
        let before = self.document.clone();
        let next_doc = match self.compute_next_document(&command) {
            Ok(doc) => doc,
            Err(err) => {
                if let SceneEditError::RonDiagnostics(ref report) = err {
                    self.last_diagnostics = report.clone();
                }
                return Err(err);
            }
        };

        let report = next_doc.validate(&self.context, None, Some(&self.prefabs));
        if report.has_errors() {
            self.last_diagnostics = report.clone();
            return Err(SceneEditError::RonDiagnostics(report));
        }

        let canonical = match next_doc.to_canonical_ron() {
            Ok(doc) => doc,
            Err(err) => {
                let diag =
                    RonDiagnosticReport::single(diagnose_persist_error(None, &self.context, &err));
                self.last_diagnostics = diag;
                return Err(SceneEditError::Encode(err.to_string()));
            }
        };

        let merge_key = command.merge_key().map(ToOwned::to_owned);
        self.document = next_doc;
        self.last_diagnostics = RonDiagnosticReport::new();
        self.redo_stack.clear();

        if let Some(ref key) = merge_key
            && let Some(last) = self.undo_stack.last_mut()
            && last.merge_key.as_deref() == Some(key.as_str())
        {
            if last.before == self.document {
                let _ = self.undo_stack.pop();
            } else {
                last.command = command;
                last.after = self.document.clone();
            }
        } else {
            self.undo_stack.push(SceneUndoEntry {
                command,
                merge_key,
                before,
                after: self.document.clone(),
            });
        }

        self.dirty = canonical.digest != self.baseline_ron.digest
            || canonical.text != self.baseline_ron.text;
        Ok(canonical)
    }

    pub fn undo(&mut self) -> Result<Option<SceneEditCommand>, SceneEditError> {
        let Some(entry) = self.undo_stack.pop() else {
            return Ok(None);
        };
        let canonical = entry.before.to_canonical_ron()?;
        let cmd = entry.command.clone();
        self.document = entry.before.clone();
        self.redo_stack.push(entry);
        self.last_diagnostics = RonDiagnosticReport::new();
        self.dirty = canonical.digest != self.baseline_ron.digest
            || canonical.text != self.baseline_ron.text;
        Ok(Some(cmd))
    }

    pub fn redo(&mut self) -> Result<Option<SceneEditCommand>, SceneEditError> {
        let Some(entry) = self.redo_stack.pop() else {
            return Ok(None);
        };
        let canonical = entry.after.to_canonical_ron()?;
        let cmd = entry.command.clone();
        self.document = entry.after.clone();
        self.undo_stack.push(entry);
        self.last_diagnostics = RonDiagnosticReport::new();
        self.dirty = canonical.digest != self.baseline_ron.digest
            || canonical.text != self.baseline_ron.text;
        Ok(Some(cmd))
    }

    pub fn reload_from_ron(
        &mut self,
        ron_str: &str,
    ) -> Result<SceneReloadOutcome, RonDiagnosticReport> {
        let parsed = match SceneDocument::from_ron_str(ron_str, &self.context, Some(&self.prefabs))
        {
            Ok(doc) => doc,
            Err(report) => {
                self.last_diagnostics = report.clone();
                return Err(report);
            }
        };

        let canonical = match parsed.to_canonical_ron() {
            Ok(doc) => doc,
            Err(err) => {
                let report = RonDiagnosticReport::single(diagnose_persist_error(
                    Some(ron_str),
                    &self.context,
                    &err,
                ));
                self.last_diagnostics = report.clone();
                return Err(report);
            }
        };

        let current_canonical = self.document.to_canonical_ron().ok();
        let unchanged = current_canonical
            .as_ref()
            .is_some_and(|cur| cur.digest == canonical.digest && cur.text == canonical.text);

        if unchanged {
            self.baseline_ron = canonical.clone();
            self.dirty = false;
            self.last_diagnostics = RonDiagnosticReport::new();
            return Ok(SceneReloadOutcome::Unchanged { canonical });
        }

        let before = self.document.clone();
        self.document = parsed;
        self.baseline_ron = canonical.clone();
        self.dirty = false;
        self.last_diagnostics = RonDiagnosticReport::new();
        self.redo_stack.clear();
        self.undo_stack.push(SceneUndoEntry {
            command: SceneEditCommand::ApplyExternalRon {
                ron_source: ron_str.to_owned(),
            },
            merge_key: None,
            before,
            after: self.document.clone(),
        });
        Ok(SceneReloadOutcome::Reloaded { canonical })
    }

    pub fn materialize_world(
        &mut self,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<usize, SceneEditError> {
        let resolved = self
            .resolve_scene()
            .map_err(SceneEditError::RonDiagnostics)?;

        let mut node_index_by_id = BTreeMap::new();
        let ordered_node_ids: Vec<String> = resolved.nodes.keys().cloned().collect();
        for (idx, node_id) in ordered_node_ids.iter().enumerate() {
            node_index_by_id.insert(node_id.clone(), idx);
        }

        let mut asset_entities = Vec::with_capacity(ordered_node_ids.len());
        for (idx, node_id) in ordered_node_ids.iter().enumerate() {
            let node = &resolved.nodes[node_id];
            let parent_index = node
                .parent
                .as_ref()
                .and_then(|parent_id| node_index_by_id.get(parent_id).copied());
            let mut asset_components = BTreeMap::new();
            for (comp_name, comp_data) in &node.components {
                let mut converted = AssetComponentData::new();
                let Some(metas) = inspector.field_metas(comp_name) else {
                    continue;
                };
                for (field_name, prop_val) in &comp_data.fields {
                    let Some(meta) = metas.iter().find(|m| m.name == field_name.as_str()) else {
                        return Err(SceneEditError::WorldSync {
                            message: format!(
                                "unknown field `{comp_name}.{field_name}` on node `{node_id}`"
                            ),
                        });
                    };
                    if meta.read_only {
                        continue;
                    }
                    let enum_variants = inspector.field_enum_variants(comp_name, field_name);
                    let field_val = persist_to_field_value(prop_val, &meta.kind, enum_variants)
                        .map_err(|err| SceneEditError::WorldSync {
                            message: format!(
                                "failed to convert `{comp_name}.{field_name}` on node `{node_id}`: {err}"
                            ),
                        })?;
                    let serialized =
                        field_value_to_serialized(&field_val).map_err(|err| {
                            SceneEditError::WorldSync {
                                message: format!(
                                    "failed to serialize `{comp_name}.{field_name}` on node `{node_id}`: {err}"
                                ),
                            }
                        })?;
                    converted.fields.insert(field_name.clone(), serialized);
                }
                asset_components.insert(comp_name.clone(), converted);
            }

            asset_entities.push(ResolvedEntity {
                id_path: vec![LocalId((idx as u64) + 1)],
                name: node.name.clone(),
                parent_index,
                components: asset_components,
            });
        }

        let asset_scene = AssetResolvedScene {
            name: resolved.name.clone(),
            entities: asset_entities,
            warnings: Vec::new(),
        };

        for existing in world.entities_sorted() {
            let _ = world.despawn(existing);
        }

        let spawned =
            spawner
                .spawn_scene(world, &asset_scene)
                .map_err(|err| SceneEditError::WorldSync {
                    message: err.to_string(),
                })?;

        self.entity_map.clear();
        for (node_id, entity) in ordered_node_ids.iter().zip(spawned.iter().copied()) {
            let node = &resolved.nodes[node_id];
            let _ = world.insert_one(entity, EntityName::new(node.name.clone()));
            let _ = world.insert_one(entity, EntityPersistentId::new(node_id.clone()));
            let tf = Transform {
                translation: Vec3::from_array(node.transform.translation),
                rotation: Quat::from_array(node.transform.rotation),
                scale: Vec3::from_array(node.transform.scale),
            };
            if world.get::<Transform>(entity).is_err() {
                let _ = world.insert_one(entity, tf);
            } else if !node.components.contains_key("Transform")
                && let Ok(mut existing_tf) = world.get_mut::<Transform>(entity)
            {
                *existing_tf = tf;
            }
            self.entity_map.bind(node_id.clone(), entity);
        }

        Ok(spawned.len())
    }

    pub fn sync_node_to_world(
        &self,
        node_id: &str,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
    ) -> Result<bool, SceneEditError> {
        let Some(entity) = self.entity_map.resolve_entity(world, node_id) else {
            return Ok(false);
        };
        let resolved = self
            .resolve_scene()
            .map_err(SceneEditError::RonDiagnostics)?;
        let Some(node) = resolved.nodes.get(node_id) else {
            return Ok(false);
        };

        let tf = Transform {
            translation: Vec3::from_array(node.transform.translation),
            rotation: Quat::from_array(node.transform.rotation),
            scale: Vec3::from_array(node.transform.scale),
        };
        if let Ok(mut existing_tf) = world.get_mut::<Transform>(entity) {
            *existing_tf = tf;
        } else {
            let _ = world.insert_one(entity, tf);
        }

        for (comp_name, comp_data) in &node.components {
            let Some(metas) = inspector.field_metas(comp_name) else {
                continue;
            };
            for (field_name, prop_val) in &comp_data.fields {
                let Some(meta) = metas.iter().find(|m| m.name == field_name.as_str()) else {
                    return Err(SceneEditError::WorldSync {
                        message: format!(
                            "unknown field `{comp_name}.{field_name}` on node `{node_id}`"
                        ),
                    });
                };
                if meta.read_only {
                    continue;
                }
                let enum_variants = inspector.field_enum_variants(comp_name, field_name);
                let field_val = persist_to_field_value(prop_val, &meta.kind, enum_variants)
                    .map_err(|err| SceneEditError::WorldSync {
                        message: format!(
                            "failed to convert `{comp_name}.{field_name}` on node `{node_id}`: {err}"
                        ),
                    })?;
                let _ = inspector
                    .set_field(world, entity, comp_name, field_name, field_val)
                    .map_err(|err| SceneEditError::WorldSync {
                        message: err.to_string(),
                    })?;
            }
        }

        Ok(true)
    }

    pub fn sync_dirty_nodes_to_world(
        &mut self,
        dirty_nodes: &[String],
        force_rematerialize: bool,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneSyncOutcome, SceneEditError> {
        let canonical = self.export_canonical_ron()?;
        if !force_rematerialize && !dirty_nodes.is_empty() {
            let mut all_present = true;
            for node_id in dirty_nodes {
                if self.entity_map.resolve_entity(world, node_id).is_none() {
                    all_present = false;
                    break;
                }
            }
            if all_present {
                let mut synced = Vec::with_capacity(dirty_nodes.len());
                for node_id in dirty_nodes {
                    if self.sync_node_to_world(node_id, world, inspector)? {
                        synced.push(node_id.clone());
                    }
                }
                return Ok(SceneSyncOutcome {
                    mode: SceneSyncMode::Incremental,
                    canonical,
                    synced_nodes: synced,
                });
            }
        }

        let _ = self.materialize_world(world, inspector, spawner)?;
        let synced_nodes = self
            .entity_map
            .node_ids()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        Ok(SceneSyncOutcome {
            mode: SceneSyncMode::Rematerialized,
            canonical,
            synced_nodes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_component_field_and_sync(
        &mut self,
        node_id: &str,
        component: &str,
        field: &str,
        value: &FieldValue,
        merge_key: Option<SceneMergeKey>,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneSyncOutcome, SceneEditError> {
        let _ = self.apply_field_value(node_id, component, field, value, merge_key)?;
        self.sync_dirty_nodes_to_world(&[node_id.to_owned()], false, world, inspector, spawner)
    }

    pub fn apply_and_sync(
        &mut self,
        command: SceneEditCommand,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneSyncOutcome, SceneEditError> {
        let is_structural = command.is_structural();
        let affected = command.affected_node_id().map(ToOwned::to_owned);
        let _ = self.apply_command(command)?;
        let dirty_nodes = affected.into_iter().collect::<Vec<_>>();
        self.sync_dirty_nodes_to_world(&dirty_nodes, is_structural, world, inspector, spawner)
    }

    pub fn undo_and_sync(
        &mut self,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<Option<SceneSyncOutcome>, SceneEditError> {
        let Some(cmd) = self.undo()? else {
            return Ok(None);
        };
        let is_structural = cmd.is_structural();
        let dirty_nodes = cmd
            .affected_node_id()
            .map(ToOwned::to_owned)
            .into_iter()
            .collect::<Vec<_>>();
        let outcome =
            self.sync_dirty_nodes_to_world(&dirty_nodes, is_structural, world, inspector, spawner)?;
        Ok(Some(outcome))
    }

    pub fn redo_and_sync(
        &mut self,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<Option<SceneSyncOutcome>, SceneEditError> {
        let Some(cmd) = self.redo()? else {
            return Ok(None);
        };
        let is_structural = cmd.is_structural();
        let dirty_nodes = cmd
            .affected_node_id()
            .map(ToOwned::to_owned)
            .into_iter()
            .collect::<Vec<_>>();
        let outcome =
            self.sync_dirty_nodes_to_world(&dirty_nodes, is_structural, world, inspector, spawner)?;
        Ok(Some(outcome))
    }

    pub fn reload_from_ron_and_sync(
        &mut self,
        ron_str: &str,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneReloadOutcome, SceneEditError> {
        let outcome = self
            .reload_from_ron(ron_str)
            .map_err(SceneEditError::RonDiagnostics)?;
        let _ = self.materialize_world(world, inspector, spawner)?;
        Ok(outcome)
    }

    pub fn restore_world_after_pie(
        &mut self,
        world: &mut World,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
    ) -> Result<SceneSyncOutcome, SceneEditError> {
        self.sync_dirty_nodes_to_world(&[], true, world, inspector, spawner)
    }

    fn compute_next_document(
        &self,
        command: &SceneEditCommand,
    ) -> Result<SceneDocument, SceneEditError> {
        match command {
            SceneEditCommand::SetNodeTransform {
                node_id, transform, ..
            } => {
                if !transform.is_finite() {
                    return Err(SceneEditError::RonDiagnostics(RonDiagnosticReport::single(
                        RonDiagnostic::error(
                            "SCENE_EDIT_NON_FINITE_TRANSFORM",
                            &self.context,
                            "transform contains non-finite float component",
                            "Provide finite translation, rotation, and scale values.",
                        )
                        .with_field_path(format!("nodes[\"{node_id}\"].transform")),
                    )));
                }
                if !transform.has_valid_rotation() {
                    return Err(SceneEditError::RonDiagnostics(RonDiagnosticReport::single(
                        RonDiagnostic::error(
                            "SCENE_EDIT_DEGENERATE_ROTATION",
                            &self.context,
                            "transform rotation quaternion has near-zero length",
                            "Provide a non-zero quaternion such as [0.0, 0.0, 0.0, 1.0].",
                        )
                        .with_field_path(format!("nodes[\"{node_id}\"].transform.rotation")),
                    )));
                }
                let mut next = self.document.clone();
                let Some(node) = next.nodes.get_mut(node_id) else {
                    return Err(SceneEditError::NodeNotFound {
                        node_id: node_id.clone(),
                    });
                };
                node.transform = *transform;
                Ok(next)
            }
            SceneEditCommand::SetComponentField {
                node_id,
                component,
                field,
                value,
                ..
            } => {
                if component.trim().is_empty() {
                    return Err(SceneEditError::InvalidArgument {
                        message: String::from("component name must not be empty"),
                    });
                }
                if field.trim().is_empty() {
                    return Err(SceneEditError::InvalidArgument {
                        message: String::from("field name must not be empty"),
                    });
                }
                if let Some(prop) = value
                    && !property_value_is_finite(prop)
                {
                    return Err(SceneEditError::RonDiagnostics(RonDiagnosticReport::single(
                        RonDiagnostic::error(
                            "SCENE_EDIT_NON_FINITE_PROPERTY",
                            &self.context,
                            "component field value contains non-finite float",
                            "Provide finite numeric values for all component fields.",
                        )
                        .with_field_path(format!(
                            "nodes[\"{node_id}\"].components[\"{component}\"].fields[\"{field}\"]"
                        )),
                    )));
                }
                let mut next = self.document.clone();
                let Some(node) = next.nodes.get_mut(node_id) else {
                    return Err(SceneEditError::NodeNotFound {
                        node_id: node_id.clone(),
                    });
                };
                match value {
                    Some(prop) => {
                        node.components
                            .entry(component.clone())
                            .or_default()
                            .fields
                            .insert(field.clone(), prop.clone());
                    }
                    None => {
                        if let Some(comp) = node.components.get_mut(component) {
                            comp.fields.remove(field);
                        }
                    }
                }
                Ok(next)
            }
            SceneEditCommand::SetPrefabOverride {
                node_id,
                component,
                override_entry,
                ..
            } => {
                if component.trim().is_empty() {
                    return Err(SceneEditError::InvalidArgument {
                        message: String::from("component name must not be empty"),
                    });
                }
                let mut next = self.document.clone();
                let Some(node) = next.nodes.get_mut(node_id) else {
                    return Err(SceneEditError::NodeNotFound {
                        node_id: node_id.clone(),
                    });
                };
                let Some(prefab) = node.prefab.as_mut() else {
                    return Err(SceneEditError::NodeHasNoPrefab {
                        node_id: node_id.clone(),
                    });
                };
                prefab
                    .overrides
                    .insert(component.clone(), override_entry.clone());
                Ok(next)
            }
            SceneEditCommand::ResetPrefabOverride { node_id, component } => {
                let mut next = self.document.clone();
                let Some(node) = next.nodes.get_mut(node_id) else {
                    return Err(SceneEditError::NodeNotFound {
                        node_id: node_id.clone(),
                    });
                };
                let Some(prefab) = node.prefab.as_mut() else {
                    return Err(SceneEditError::NodeHasNoPrefab {
                        node_id: node_id.clone(),
                    });
                };
                match component {
                    Some(comp_name) => {
                        prefab.overrides.remove(comp_name);
                    }
                    None => {
                        prefab.overrides.clear();
                    }
                }
                Ok(next)
            }
            SceneEditCommand::InsertNode { node } => {
                if node.id.trim().is_empty() {
                    return Err(SceneEditError::InvalidArgument {
                        message: String::from("node id must not be empty"),
                    });
                }
                if self.document.nodes.contains_key(&node.id) {
                    return Err(SceneEditError::DuplicateNodeId {
                        node_id: node.id.clone(),
                    });
                }
                let mut next = self.document.clone();
                next.insert_node(node.clone());
                Ok(next)
            }
            SceneEditCommand::RemoveNode { node_id } => {
                if !self.document.nodes.contains_key(node_id) {
                    return Err(SceneEditError::NodeNotFound {
                        node_id: node_id.clone(),
                    });
                }
                let children: Vec<String> = self
                    .document
                    .nodes
                    .values()
                    .filter(|candidate| candidate.parent.as_deref() == Some(node_id.as_str()))
                    .map(|candidate| candidate.id.clone())
                    .collect();
                if !children.is_empty() {
                    return Err(SceneEditError::NodeHasChildren {
                        node_id: node_id.clone(),
                        children,
                    });
                }
                let mut next = self.document.clone();
                next.nodes.remove(node_id);
                Ok(next)
            }
            SceneEditCommand::ApplyExternalRon { ron_source } => {
                SceneDocument::from_ron_str(ron_source, &self.context, Some(&self.prefabs))
                    .map_err(SceneEditError::RonDiagnostics)
            }
        }
    }
}

#[must_use]
pub fn compute_prefab_override_diff(
    template: &PrefabTemplate,
    node: &SceneNode,
) -> BTreeMap<String, ComponentOverride> {
    let base_components = template
        .nodes
        .get(&template.root_node_id)
        .map(|root| &root.components);

    let effective_components = build_effective_node_components(base_components, node);
    diff_component_maps(base_components, &effective_components)
}

fn build_effective_node_components(
    base_components: Option<&BTreeMap<String, ComponentData>>,
    node: &SceneNode,
) -> BTreeMap<String, ComponentData> {
    match &node.prefab {
        Some(prefab) => {
            let mut effective = base_components.cloned().unwrap_or_default();
            apply_component_overrides(&mut effective, &prefab.overrides);
            for (comp_name, local_comp) in &node.components {
                let entry = effective.entry(comp_name.clone()).or_default();
                for (field_name, field_val) in &local_comp.fields {
                    entry.fields.insert(field_name.clone(), field_val.clone());
                }
            }
            effective
        }
        None => node.components.clone(),
    }
}

fn apply_component_overrides(
    components: &mut BTreeMap<String, ComponentData>,
    overrides: &BTreeMap<String, ComponentOverride>,
) {
    for (comp_name, comp_override) in overrides {
        match comp_override {
            ComponentOverride::Replace(data) => {
                components.insert(comp_name.clone(), data.clone());
            }
            ComponentOverride::Patch(field_overrides) => {
                let entry = components.entry(comp_name.clone()).or_default();
                for (field_name, field_override) in field_overrides {
                    match field_override {
                        FieldOverride::Set(val) => {
                            entry.fields.insert(field_name.clone(), val.clone());
                        }
                        FieldOverride::Remove => {
                            entry.fields.remove(field_name);
                        }
                    }
                }
            }
            ComponentOverride::Remove => {
                components.remove(comp_name);
            }
        }
    }
}

fn diff_component_maps(
    base_components: Option<&BTreeMap<String, ComponentData>>,
    target_components: &BTreeMap<String, ComponentData>,
) -> BTreeMap<String, ComponentOverride> {
    let mut overrides = BTreeMap::new();
    let empty_base = BTreeMap::new();
    let base = base_components.unwrap_or(&empty_base);

    for (comp_name, base_comp) in base {
        match target_components.get(comp_name) {
            None => {
                overrides.insert(comp_name.clone(), ComponentOverride::Remove);
            }
            Some(target_comp) => {
                let mut field_patches = BTreeMap::new();
                for (field_name, base_val) in &base_comp.fields {
                    match target_comp.fields.get(field_name) {
                        None => {
                            field_patches.insert(field_name.clone(), FieldOverride::Remove);
                        }
                        Some(target_val) if target_val != base_val => {
                            field_patches
                                .insert(field_name.clone(), FieldOverride::Set(target_val.clone()));
                        }
                        Some(_) => {}
                    }
                }
                for (field_name, target_val) in &target_comp.fields {
                    if !base_comp.fields.contains_key(field_name) {
                        field_patches
                            .insert(field_name.clone(), FieldOverride::Set(target_val.clone()));
                    }
                }
                if !field_patches.is_empty() {
                    overrides.insert(comp_name.clone(), ComponentOverride::Patch(field_patches));
                }
            }
        }
    }

    for (comp_name, target_comp) in target_components {
        if !base.contains_key(comp_name) {
            overrides.insert(
                comp_name.clone(),
                ComponentOverride::Replace(target_comp.clone()),
            );
        }
    }

    overrides
}

fn property_value_is_finite(value: &PropertyValue) -> bool {
    match value {
        PropertyValue::Bool(_)
        | PropertyValue::Int(_)
        | PropertyValue::Uint(_)
        | PropertyValue::String(_) => true,
        PropertyValue::Float(v) => v.is_finite(),
        PropertyValue::Vec2(v) => v.iter().all(|c| c.is_finite()),
        PropertyValue::Vec3(v) => v.iter().all(|c| c.is_finite()),
        PropertyValue::Vec4(v) => v.iter().all(|c| c.is_finite()),
        PropertyValue::List(items) => items.iter().all(property_value_is_finite),
        PropertyValue::Map(entries) => entries.values().all(property_value_is_finite),
    }
}
