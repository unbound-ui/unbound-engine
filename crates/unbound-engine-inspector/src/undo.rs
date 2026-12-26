use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{Entity, FieldValue, World};

use crate::error::InspectorError;
use crate::registry::{InspectorComponentRegistry, find_entity_by_bits};
#[cfg(feature = "editor")]
pub use crate::scene_edit::SceneMergeKey;

#[deprecated(
    since = "0.2.0",
    note = "use SceneEditSession / SceneMergeKey SSOT undo/redo instead"
)]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MergeKey {
    pub entity_bits: u64,
    pub component: String,
    pub field: String,
    pub drag_session_id: u64,
}

#[allow(deprecated)]
impl MergeKey {
    #[must_use]
    pub fn new(
        entity_bits: u64,
        component: impl Into<String>,
        field: impl Into<String>,
        drag_session_id: u64,
    ) -> Self {
        Self {
            entity_bits,
            component: component.into(),
            field: field.into(),
            drag_session_id,
        }
    }
}

#[deprecated(
    since = "0.2.0",
    note = "use SceneEditSession / SceneEditCommand SSOT undo/redo instead"
)]
#[allow(deprecated)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldEditCommand {
    pub entity_bits: u64,
    pub component: String,
    pub field: String,
    pub before: SerializedFieldValue,
    pub after: SerializedFieldValue,
    pub merge_key: Option<MergeKey>,
    pub label: String,
}

#[deprecated(
    since = "0.2.0",
    note = "use SceneEditSession SSOT undo/redo instead"
)]
#[allow(deprecated)]
#[derive(Debug, Clone, Default)]
pub struct SceneUndoStack {
    undo_stack: Vec<FieldEditCommand>,
    redo_stack: Vec<FieldEditCommand>,
    max_history: usize,
}

#[allow(deprecated)]
impl SceneUndoStack {
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(256)
    }

    #[must_use]
    pub fn with_capacity(max_history: usize) -> Self {
        Self {
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            max_history: max_history.max(1),
        }
    }

    pub fn push_or_merge(&mut self, command: FieldEditCommand) {
        self.redo_stack.clear();

        if let Some(ref key) = command.merge_key
            && let Some(top) = self.undo_stack.last_mut()
            && top.merge_key.as_ref() == Some(key)
        {
            top.after = command.after;
            top.label = command.label;
            return;
        }

        if self.undo_stack.len() >= self.max_history {
            let overflow = self.undo_stack.len() + 1 - self.max_history;
            self.undo_stack.drain(0..overflow);
        }
        self.undo_stack.push(command);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_and_record(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        entity: Entity,
        component: &str,
        field: &str,
        new_value: FieldValue,
        merge_key: Option<MergeKey>,
        label: impl Into<String>,
    ) -> Result<(), InspectorError> {
        let after = SerializedFieldValue::from(&new_value);
        let previous = registry.set_field(world, entity, component, field, new_value)?;
        let before = SerializedFieldValue::from(previous);
        if before == after {
            return Ok(());
        }
        self.push_or_merge(FieldEditCommand {
            entity_bits: entity.to_bits().get(),
            component: component.to_owned(),
            field: field.to_owned(),
            before,
            after,
            merge_key,
            label: label.into(),
        });
        Ok(())
    }

    pub fn undo(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        let Some(cmd) = self.undo_stack.pop() else {
            return Ok(None);
        };
        let entity =
            find_entity_by_bits(world, cmd.entity_bits).ok_or(InspectorError::EntityNotFound {
                entity_bits: cmd.entity_bits,
            })?;
        if let Err(err) = registry.set_field(
            world,
            entity,
            &cmd.component,
            &cmd.field,
            cmd.before.to_field_value(),
        ) {
            self.undo_stack.push(cmd);
            return Err(err);
        }
        self.redo_stack.push(cmd.clone());
        Ok(Some(cmd))
    }

    pub fn redo(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        let Some(cmd) = self.redo_stack.pop() else {
            return Ok(None);
        };
        let entity =
            find_entity_by_bits(world, cmd.entity_bits).ok_or(InspectorError::EntityNotFound {
                entity_bits: cmd.entity_bits,
            })?;
        if let Err(err) = registry.set_field(
            world,
            entity,
            &cmd.component,
            &cmd.field,
            cmd.after.to_field_value(),
        ) {
            self.redo_stack.push(cmd);
            return Err(err);
        }
        self.undo_stack.push(cmd.clone());
        Ok(Some(cmd))
    }

    #[must_use]
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    #[must_use]
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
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
    pub fn undo_entries(&self) -> &[FieldEditCommand] {
        &self.undo_stack
    }

    pub fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
}

#[deprecated(
    since = "0.2.0",
    note = "use SceneEditSession SSOT undo/redo instead"
)]
#[allow(deprecated)]
#[derive(Debug, Clone, Default)]
pub struct SceneUndoManager {
    stacks: BTreeMap<String, SceneUndoStack>,
    default_capacity: usize,
}

#[allow(deprecated)]
impl SceneUndoManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stacks: BTreeMap::new(),
            default_capacity: 256,
        }
    }

    pub fn stack_mut(&mut self, scene_id: &str) -> &mut SceneUndoStack {
        let cap = self.default_capacity.max(1);
        self.stacks
            .entry(scene_id.to_owned())
            .or_insert_with(|| SceneUndoStack::with_capacity(cap))
    }

    #[must_use]
    pub fn stack(&self, scene_id: &str) -> Option<&SceneUndoStack> {
        self.stacks.get(scene_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_and_record(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        entity: Entity,
        component: &str,
        field: &str,
        new_value: FieldValue,
        merge_key: Option<MergeKey>,
        label: impl Into<String>,
    ) -> Result<(), InspectorError> {
        self.stack_mut(scene_id).apply_and_record(
            world, registry, entity, component, field, new_value, merge_key, label,
        )
    }

    pub fn undo(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        self.stack_mut(scene_id).undo(world, registry)
    }

    pub fn redo(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        self.stack_mut(scene_id).redo(world, registry)
    }

    pub fn reset_scene(&mut self, scene_id: &str) {
        if let Some(stack) = self.stacks.get_mut(scene_id) {
            stack.clear();
        }
    }

    pub fn clear_all(&mut self) {
        self.stacks.clear();
    }
}
