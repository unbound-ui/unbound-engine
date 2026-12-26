use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{CanonicalRonDocument, to_canonical_ron};
use crate::error::{PersistError, PersistResult};
use crate::scene::{
    ComponentData, ComponentOverride, FieldOverride, NodeOverride, PrefabInstance, PrefabTemplate,
    PropertyValue, SceneTransform,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OverrideTargetPath {
    RootComponent {
        component: String,
    },
    RootComponentField {
        component: String,
        field: String,
    },
    ChildName {
        child_id: String,
    },
    ChildEnabled {
        child_id: String,
    },
    ChildTransform {
        child_id: String,
    },
    ChildTag {
        child_id: String,
        tag: String,
    },
    ChildComponent {
        child_id: String,
        component: String,
    },
    ChildComponentField {
        child_id: String,
        component: String,
        field: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OverrideOperation {
    SetComponent(ComponentData),
    RemoveComponent,
    SetField(PropertyValue),
    RemoveField,
    SetName(String),
    SetEnabled(bool),
    SetTransform(SceneTransform),
    AddTag,
    RemoveTag,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabOverrideEntry {
    pub path: OverrideTargetPath,
    pub operation: OverrideOperation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefabOverridePatch {
    pub template_id: String,
    pub entries: Vec<PrefabOverrideEntry>,
}

impl PrefabOverridePatch {
    #[must_use]
    pub fn new(template_id: impl Into<String>, entries: Vec<PrefabOverrideEntry>) -> Self {
        let mut patch = Self {
            template_id: template_id.into(),
            entries,
        };
        patch.normalize();
        patch
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn from_instance(instance: &PrefabInstance) -> Self {
        let mut entries = Vec::new();
        collect_component_override_entries(&instance.overrides, None, &mut entries);
        for (child_id, child_override) in &instance.child_overrides {
            if let Some(name) = &child_override.name {
                entries.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildName {
                        child_id: child_id.clone(),
                    },
                    operation: OverrideOperation::SetName(name.clone()),
                });
            }
            if let Some(enabled) = child_override.enabled {
                entries.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildEnabled {
                        child_id: child_id.clone(),
                    },
                    operation: OverrideOperation::SetEnabled(enabled),
                });
            }
            if let Some(transform) = child_override.transform {
                entries.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildTransform {
                        child_id: child_id.clone(),
                    },
                    operation: OverrideOperation::SetTransform(transform),
                });
            }
            for tag in &child_override.remove_tags {
                entries.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildTag {
                        child_id: child_id.clone(),
                        tag: tag.clone(),
                    },
                    operation: OverrideOperation::RemoveTag,
                });
            }
            for tag in &child_override.add_tags {
                entries.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildTag {
                        child_id: child_id.clone(),
                        tag: tag.clone(),
                    },
                    operation: OverrideOperation::AddTag,
                });
            }
            collect_component_override_entries(
                &child_override.components,
                Some(child_id),
                &mut entries,
            );
        }
        Self::new(instance.template_id.clone(), entries)
    }

    pub fn diff_instances(base: &PrefabInstance, target: &PrefabInstance) -> PersistResult<Self> {
        if base.template_id != target.template_id {
            return Err(PersistError::SnapshotDiffConflict {
                key: String::from("prefab.template_id"),
                reason: format!(
                    "cannot diff prefab instances with different templates: `{}` vs `{}`",
                    base.template_id, target.template_id
                ),
            });
        }
        let base_patch = Self::from_instance(base);
        let target_patch = Self::from_instance(target);
        let base_map: BTreeMap<OverrideTargetPath, OverrideOperation> = base_patch
            .entries
            .into_iter()
            .map(|entry| (entry.path, entry.operation))
            .collect();
        let mut diff_entries = Vec::new();
        for entry in target_patch.entries {
            if base_map.get(&entry.path) != Some(&entry.operation) {
                diff_entries.push(entry);
            }
        }
        Ok(Self::new(target.template_id.clone(), diff_entries))
    }

    pub fn diff_against_template(
        template: &PrefabTemplate,
        instance: &PrefabInstance,
    ) -> PersistResult<Self> {
        if template.id != instance.template_id {
            return Err(PersistError::SnapshotDiffConflict {
                key: String::from("prefab.template_id"),
                reason: format!(
                    "template id `{}` does not match instance template_id `{}`",
                    template.id, instance.template_id
                ),
            });
        }
        let full = Self::from_instance(instance);
        let mut pruned = Vec::new();
        for entry in full.entries {
            if !is_noop_against_template(template, &entry) {
                pruned.push(entry);
            }
        }
        Ok(Self::new(instance.template_id.clone(), pruned))
    }

    pub fn normalize(&mut self) {
        let mut folded = PrefabInstance::new(self.template_id.clone());
        apply_entries_to_instance(&mut folded, &self.entries);
        prune_empty_overrides(&mut folded);

        let mut canonical_map: BTreeMap<OverrideTargetPath, OverrideOperation> = BTreeMap::new();
        let mut flat = Vec::new();
        collect_component_override_entries(&folded.overrides, None, &mut flat);
        for (child_id, child_override) in &folded.child_overrides {
            if let Some(name) = &child_override.name {
                flat.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildName {
                        child_id: child_id.clone(),
                    },
                    operation: OverrideOperation::SetName(name.clone()),
                });
            }
            if let Some(enabled) = child_override.enabled {
                flat.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildEnabled {
                        child_id: child_id.clone(),
                    },
                    operation: OverrideOperation::SetEnabled(enabled),
                });
            }
            if let Some(transform) = child_override.transform {
                flat.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildTransform {
                        child_id: child_id.clone(),
                    },
                    operation: OverrideOperation::SetTransform(transform),
                });
            }
            for tag in &child_override.remove_tags {
                flat.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildTag {
                        child_id: child_id.clone(),
                        tag: tag.clone(),
                    },
                    operation: OverrideOperation::RemoveTag,
                });
            }
            for tag in &child_override.add_tags {
                flat.push(PrefabOverrideEntry {
                    path: OverrideTargetPath::ChildTag {
                        child_id: child_id.clone(),
                        tag: tag.clone(),
                    },
                    operation: OverrideOperation::AddTag,
                });
            }
            collect_component_override_entries(
                &child_override.components,
                Some(child_id),
                &mut flat,
            );
        }

        for entry in flat {
            canonical_map.insert(entry.path, entry.operation);
        }

        self.entries = canonical_map
            .into_iter()
            .map(|(path, operation)| PrefabOverrideEntry { path, operation })
            .collect();
    }

    pub fn merge_deterministic(base_layer: &Self, top_layer: &Self) -> PersistResult<Self> {
        if base_layer.template_id != top_layer.template_id {
            return Err(PersistError::SnapshotDiffConflict {
                key: String::from("prefab.template_id"),
                reason: format!(
                    "cannot merge override patches for different templates: `{}` vs `{}`",
                    base_layer.template_id, top_layer.template_id
                ),
            });
        }
        let mut combined = Vec::with_capacity(base_layer.entries.len() + top_layer.entries.len());
        combined.extend(base_layer.entries.iter().cloned());
        combined.extend(top_layer.entries.iter().cloned());
        Ok(Self::new(base_layer.template_id.clone(), combined))
    }

    pub fn apply_to_instance(&self, instance: &PrefabInstance) -> PersistResult<PrefabInstance> {
        if self.template_id != instance.template_id {
            return Err(PersistError::SnapshotDiffConflict {
                key: String::from("prefab.template_id"),
                reason: format!(
                    "override patch template `{}` does not match instance template `{}`",
                    self.template_id, instance.template_id
                ),
            });
        }
        let mut next = instance.clone();
        apply_entries_to_instance(&mut next, &self.entries);
        prune_empty_overrides(&mut next);
        Ok(next)
    }

    #[must_use]
    pub fn revert_paths(instance: &PrefabInstance, paths: &[OverrideTargetPath]) -> PrefabInstance {
        let mut next = instance.clone();
        for path in paths {
            revert_single_path(&mut next, path);
        }
        prune_empty_overrides(&mut next);
        next
    }

    #[must_use]
    pub fn revert_all(instance: &PrefabInstance) -> PrefabInstance {
        PrefabInstance::new(instance.template_id.clone())
    }

    pub fn to_canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    pub fn content_digest(&self) -> PersistResult<[u8; 32]> {
        Ok(self.to_canonical_ron()?.digest)
    }
}

fn collect_component_override_entries(
    overrides: &BTreeMap<String, ComponentOverride>,
    child_id: Option<&str>,
    out: &mut Vec<PrefabOverrideEntry>,
) {
    for (component, comp_override) in overrides {
        match comp_override {
            ComponentOverride::Replace(data) => {
                let path = match child_id {
                    None => OverrideTargetPath::RootComponent {
                        component: component.clone(),
                    },
                    Some(cid) => OverrideTargetPath::ChildComponent {
                        child_id: cid.to_owned(),
                        component: component.clone(),
                    },
                };
                out.push(PrefabOverrideEntry {
                    path,
                    operation: OverrideOperation::SetComponent(data.clone()),
                });
            }
            ComponentOverride::Remove => {
                let path = match child_id {
                    None => OverrideTargetPath::RootComponent {
                        component: component.clone(),
                    },
                    Some(cid) => OverrideTargetPath::ChildComponent {
                        child_id: cid.to_owned(),
                        component: component.clone(),
                    },
                };
                out.push(PrefabOverrideEntry {
                    path,
                    operation: OverrideOperation::RemoveComponent,
                });
            }
            ComponentOverride::Patch(fields) => {
                for (field, field_override) in fields {
                    let path = match child_id {
                        None => OverrideTargetPath::RootComponentField {
                            component: component.clone(),
                            field: field.clone(),
                        },
                        Some(cid) => OverrideTargetPath::ChildComponentField {
                            child_id: cid.to_owned(),
                            component: component.clone(),
                            field: field.clone(),
                        },
                    };
                    let operation = match field_override {
                        FieldOverride::Set(value) => OverrideOperation::SetField(value.clone()),
                        FieldOverride::Remove => OverrideOperation::RemoveField,
                    };
                    out.push(PrefabOverrideEntry { path, operation });
                }
            }
        }
    }
}

fn apply_entries_to_instance(instance: &mut PrefabInstance, entries: &[PrefabOverrideEntry]) {
    for entry in entries {
        match (&entry.path, &entry.operation) {
            (
                OverrideTargetPath::RootComponent { component },
                OverrideOperation::SetComponent(data),
            ) => {
                instance
                    .overrides
                    .insert(component.clone(), ComponentOverride::Replace(data.clone()));
            }
            (
                OverrideTargetPath::RootComponent { component },
                OverrideOperation::RemoveComponent,
            ) => {
                instance
                    .overrides
                    .insert(component.clone(), ComponentOverride::Remove);
            }
            (
                OverrideTargetPath::RootComponentField { component, field },
                OverrideOperation::SetField(value),
            ) => {
                apply_field_override_entry(
                    &mut instance.overrides,
                    component,
                    field,
                    FieldOverride::Set(value.clone()),
                );
            }
            (
                OverrideTargetPath::RootComponentField { component, field },
                OverrideOperation::RemoveField,
            ) => {
                apply_field_override_entry(
                    &mut instance.overrides,
                    component,
                    field,
                    FieldOverride::Remove,
                );
            }
            (OverrideTargetPath::ChildName { child_id }, OverrideOperation::SetName(name)) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                child.name = Some(name.clone());
            }
            (
                OverrideTargetPath::ChildEnabled { child_id },
                OverrideOperation::SetEnabled(enabled),
            ) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                child.enabled = Some(*enabled);
            }
            (
                OverrideTargetPath::ChildTransform { child_id },
                OverrideOperation::SetTransform(transform),
            ) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                child.transform = Some(*transform);
            }
            (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::AddTag) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                child.remove_tags.remove(tag);
                child.add_tags.insert(tag.clone());
            }
            (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::RemoveTag) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                child.add_tags.remove(tag);
                child.remove_tags.insert(tag.clone());
            }
            (
                OverrideTargetPath::ChildComponent {
                    child_id,
                    component,
                },
                OverrideOperation::SetComponent(data),
            ) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                child
                    .components
                    .insert(component.clone(), ComponentOverride::Replace(data.clone()));
            }
            (
                OverrideTargetPath::ChildComponent {
                    child_id,
                    component,
                },
                OverrideOperation::RemoveComponent,
            ) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                child
                    .components
                    .insert(component.clone(), ComponentOverride::Remove);
            }
            (
                OverrideTargetPath::ChildComponentField {
                    child_id,
                    component,
                    field,
                },
                OverrideOperation::SetField(value),
            ) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                apply_field_override_entry(
                    &mut child.components,
                    component,
                    field,
                    FieldOverride::Set(value.clone()),
                );
            }
            (
                OverrideTargetPath::ChildComponentField {
                    child_id,
                    component,
                    field,
                },
                OverrideOperation::RemoveField,
            ) => {
                let child = instance
                    .child_overrides
                    .entry(child_id.clone())
                    .or_default();
                apply_field_override_entry(
                    &mut child.components,
                    component,
                    field,
                    FieldOverride::Remove,
                );
            }
            _ => {}
        }
    }
}

fn apply_field_override_entry(
    map: &mut BTreeMap<String, ComponentOverride>,
    component: &str,
    field: &str,
    field_override: FieldOverride,
) {
    match map.get_mut(component) {
        Some(ComponentOverride::Replace(data)) => match field_override {
            FieldOverride::Set(value) => {
                data.fields.insert(field.to_owned(), value);
            }
            FieldOverride::Remove => {
                data.fields.remove(field);
            }
        },
        Some(ComponentOverride::Patch(fields)) => {
            fields.insert(field.to_owned(), field_override);
        }
        Some(ComponentOverride::Remove) | None => {
            let mut fields = BTreeMap::new();
            fields.insert(field.to_owned(), field_override);
            map.insert(component.to_owned(), ComponentOverride::Patch(fields));
        }
    }
}

fn revert_single_path(instance: &mut PrefabInstance, path: &OverrideTargetPath) {
    match path {
        OverrideTargetPath::RootComponent { component } => {
            instance.overrides.remove(component);
        }
        OverrideTargetPath::RootComponentField { component, field } => {
            revert_component_field(&mut instance.overrides, component, field);
        }
        OverrideTargetPath::ChildName { child_id } => {
            if let Some(child) = instance.child_overrides.get_mut(child_id) {
                child.name = None;
            }
        }
        OverrideTargetPath::ChildEnabled { child_id } => {
            if let Some(child) = instance.child_overrides.get_mut(child_id) {
                child.enabled = None;
            }
        }
        OverrideTargetPath::ChildTransform { child_id } => {
            if let Some(child) = instance.child_overrides.get_mut(child_id) {
                child.transform = None;
            }
        }
        OverrideTargetPath::ChildTag { child_id, tag } => {
            if let Some(child) = instance.child_overrides.get_mut(child_id) {
                child.add_tags.remove(tag);
                child.remove_tags.remove(tag);
            }
        }
        OverrideTargetPath::ChildComponent {
            child_id,
            component,
        } => {
            if let Some(child) = instance.child_overrides.get_mut(child_id) {
                child.components.remove(component);
            }
        }
        OverrideTargetPath::ChildComponentField {
            child_id,
            component,
            field,
        } => {
            if let Some(child) = instance.child_overrides.get_mut(child_id) {
                revert_component_field(&mut child.components, component, field);
            }
        }
    }
}

fn revert_component_field(
    map: &mut BTreeMap<String, ComponentOverride>,
    component: &str,
    field: &str,
) {
    if let Some(ComponentOverride::Patch(fields)) = map.get_mut(component) {
        fields.remove(field);
    }
}

fn prune_empty_overrides(instance: &mut PrefabInstance) {
    prune_component_override_map(&mut instance.overrides);
    let mut empty_children = BTreeSet::new();
    for (child_id, child) in &mut instance.child_overrides {
        prune_component_override_map(&mut child.components);
        if is_node_override_empty(child) {
            empty_children.insert(child_id.clone());
        }
    }
    for child_id in empty_children {
        instance.child_overrides.remove(&child_id);
    }
}

fn prune_component_override_map(map: &mut BTreeMap<String, ComponentOverride>) {
    let mut empty_components = BTreeSet::new();
    for (component, comp_override) in map.iter() {
        if let ComponentOverride::Patch(fields) = comp_override
            && fields.is_empty()
        {
            empty_components.insert(component.clone());
        }
    }
    for component in empty_components {
        map.remove(&component);
    }
}

fn is_node_override_empty(child: &NodeOverride) -> bool {
    child.name.is_none()
        && child.enabled.is_none()
        && child.transform.is_none()
        && child.add_tags.is_empty()
        && child.remove_tags.is_empty()
        && child.components.is_empty()
}

fn is_noop_against_template(template: &PrefabTemplate, entry: &PrefabOverrideEntry) -> bool {
    match (&entry.path, &entry.operation) {
        (
            OverrideTargetPath::RootComponent { component },
            OverrideOperation::SetComponent(data),
        ) => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .is_some_and(|base| base == data),
        (OverrideTargetPath::RootComponent { component }, OverrideOperation::RemoveComponent) => {
            template
                .nodes
                .get(&template.root_node_id)
                .is_some_and(|root| !root.components.contains_key(component))
        }
        (
            OverrideTargetPath::RootComponentField { component, field },
            OverrideOperation::SetField(value),
        ) => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .and_then(|comp| comp.fields.get(field))
            .is_some_and(|base| base == value),
        (
            OverrideTargetPath::RootComponentField { component, field },
            OverrideOperation::RemoveField,
        ) => template
            .nodes
            .get(&template.root_node_id)
            .and_then(|root| root.components.get(component))
            .is_none_or(|comp| !comp.fields.contains_key(field)),
        (OverrideTargetPath::ChildName { child_id }, OverrideOperation::SetName(name)) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| node.name == *name),
        (OverrideTargetPath::ChildEnabled { child_id }, OverrideOperation::SetEnabled(enabled)) => {
            template
                .nodes
                .get(child_id)
                .is_some_and(|node| node.enabled == *enabled)
        }
        (
            OverrideTargetPath::ChildTransform { child_id },
            OverrideOperation::SetTransform(transform),
        ) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| node.transform == *transform),
        (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::AddTag) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| node.tags.contains(tag)),
        (OverrideTargetPath::ChildTag { child_id, tag }, OverrideOperation::RemoveTag) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| !node.tags.contains(tag)),
        (
            OverrideTargetPath::ChildComponent {
                child_id,
                component,
            },
            OverrideOperation::SetComponent(data),
        ) => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .is_some_and(|base| base == data),
        (
            OverrideTargetPath::ChildComponent {
                child_id,
                component,
            },
            OverrideOperation::RemoveComponent,
        ) => template
            .nodes
            .get(child_id)
            .is_some_and(|node| !node.components.contains_key(component)),
        (
            OverrideTargetPath::ChildComponentField {
                child_id,
                component,
                field,
            },
            OverrideOperation::SetField(value),
        ) => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .and_then(|comp| comp.fields.get(field))
            .is_some_and(|base| base == value),
        (
            OverrideTargetPath::ChildComponentField {
                child_id,
                component,
                field,
            },
            OverrideOperation::RemoveField,
        ) => template
            .nodes
            .get(child_id)
            .and_then(|node| node.components.get(component))
            .is_none_or(|comp| !comp.fields.contains_key(field)),
        _ => false,
    }
}
