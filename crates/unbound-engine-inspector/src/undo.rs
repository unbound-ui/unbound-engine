//! 按场景隔离的 Undo/Redo 命令栈（支持多步拖拽合并为单条命令）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{Entity, FieldValue, World};

use crate::error::InspectorError;
use crate::registry::{InspectorComponentRegistry, find_entity_by_bits};

/// 用于将连续拖拽/微调（scrub/gizmo）合并为单条 Undo 命令的稳定合并键。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MergeKey {
    /// 目标实体编码位。
    pub entity_bits: u64,
    /// 目标组件名。
    pub component: String,
    /// 目标字段名。
    pub field: String,
    /// 本次拖拽会话唯一编号。
    pub drag_session_id: u64,
}

impl MergeKey {
    /// 构造一次拖拽合并键。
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

/// 单条可逆的实体组件字段修改命令。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldEditCommand {
    /// 目标实体编码位。
    pub entity_bits: u64,
    /// 已注册组件名。
    pub component: String,
    /// 可检视字段名。
    pub field: String,
    /// 修改前的值。
    pub before: SerializedFieldValue,
    /// 修改后的值。
    pub after: SerializedFieldValue,
    /// 可选拖拽合并键（相同时与栈顶合并，保留最早的 `before` 并更新 `after`）。
    pub merge_key: Option<MergeKey>,
    /// 面向 UI 的可读操作标题。
    pub label: String,
}

/// 单个场景专属的 Undo/Redo 命令历史栈。
#[derive(Debug, Clone, Default)]
pub struct SceneUndoStack {
    undo_stack: Vec<FieldEditCommand>,
    redo_stack: Vec<FieldEditCommand>,
    max_history: usize,
}

impl SceneUndoStack {
    /// 创建默认容量（`256` 条）的场景撤销栈。
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(256)
    }

    /// 创建指定历史上限的场景撤销栈。
    #[must_use]
    pub fn with_capacity(max_history: usize) -> Self {
        Self {
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            max_history: max_history.max(1),
        }
    }

    /// 推入一条编辑命令；若栈顶拥有相同的 `Some(MergeKey)`，则合并为单条命令。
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

    /// 执行字段写入并自动将前后状态记录到当前场景的 Undo 栈中（支持可选拖拽合并）。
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

    /// 撤销栈顶最近一条命令，将 `before` 写回 [`World`] 并移入 Redo 栈。
    pub fn undo(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        let Some(cmd) = self.undo_stack.pop() else {
            return Ok(None);
        };
        let entity = find_entity_by_bits(world, cmd.entity_bits).ok_or(
            InspectorError::EntityNotFound {
                entity_bits: cmd.entity_bits,
            },
        )?;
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

    /// 重做栈顶最近一条已撤销命令，将 `after` 写回 [`World`] 并移回 Undo 栈。
    pub fn redo(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        let Some(cmd) = self.redo_stack.pop() else {
            return Ok(None);
        };
        let entity = find_entity_by_bits(world, cmd.entity_bits).ok_or(
            InspectorError::EntityNotFound {
                entity_bits: cmd.entity_bits,
            },
        )?;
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

    /// 当前是否可执行撤销。
    #[must_use]
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    /// 当前是否可执行重做。
    #[must_use]
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// 当前撤销栈深度。
    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    /// 当前重做栈深度。
    #[must_use]
    pub fn redo_len(&self) -> usize {
        self.redo_stack.len()
    }

    /// 返回当前撤销栈只读切片。
    #[must_use]
    pub fn undo_entries(&self) -> &[FieldEditCommand] {
        &self.undo_stack
    }

    /// 清空当前场景的撤销与重做历史。
    pub fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
}

/// 按场景标识严格隔离的多场景 Undo/Redo 管理器。
///
/// 使用 `BTreeMap` 保证确定性顺序；在场景 A 中的编辑、撤销或重置绝不污染场景 B 的历史栈。
#[derive(Debug, Clone, Default)]
pub struct SceneUndoManager {
    stacks: BTreeMap<String, SceneUndoStack>,
    default_capacity: usize,
}

impl SceneUndoManager {
    /// 创建默认配置的多场景撤销管理器。
    #[must_use]
    pub fn new() -> Self {
        Self {
            stacks: BTreeMap::new(),
            default_capacity: 256,
        }
    }

    /// 获取或初始化指定场景的专属 [`SceneUndoStack`]。
    pub fn stack_mut(&mut self, scene_id: &str) -> &mut SceneUndoStack {
        let cap = self.default_capacity.max(1);
        self.stacks
            .entry(scene_id.to_owned())
            .or_insert_with(|| SceneUndoStack::with_capacity(cap))
    }

    /// 只读查询指定场景的 [`SceneUndoStack`]。
    #[must_use]
    pub fn stack(&self, scene_id: &str) -> Option<&SceneUndoStack> {
        self.stacks.get(scene_id)
    }

    /// 在指定场景中执行属性写入并记入该场景专属 Undo 栈。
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

    /// 在指定场景执行一次撤销。
    pub fn undo(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        self.stack_mut(scene_id).undo(world, registry)
    }

    /// 在指定场景执行一次重做。
    pub fn redo(
        &mut self,
        scene_id: &str,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        self.stack_mut(scene_id).redo(world, registry)
    }

    /// 清空并重置单个场景的撤销历史。
    pub fn reset_scene(&mut self, scene_id: &str) {
        if let Some(stack) = self.stacks.get_mut(scene_id) {
            stack.clear();
        }
    }

    /// 清空所有场景的撤销历史。
    pub fn clear_all(&mut self) {
        self.stacks.clear();
    }
}
