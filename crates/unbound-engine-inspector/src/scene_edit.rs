use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_persist::{
    CanonicalRonDocument, ComponentData, ComponentOverride, FieldOverride, PersistError,
    PrefabLibrary, PrefabTemplate, PropertyValue, ResolvedScene, RonDiagnostic,
    RonDiagnosticReport, SceneDocument, SceneNode, SceneTransform, diagnose_persist_error,
};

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
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub const fn last_diagnostics(&self) -> &RonDiagnosticReport {
        &self.last_diagnostics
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
            last.command = command;
            last.after = self.document.clone();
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
