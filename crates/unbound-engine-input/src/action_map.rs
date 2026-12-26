use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::Blake3Hasher;

use crate::error::InputError;
use crate::types::{
    ActionId, DeadzoneConfig, GamepadAxis, GamepadButton, InputSourceKind, KeyCode, MouseButton,
    canonical_f32,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionKind {
    Digital,
    Axis1D,
    Axis2D,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigitalBinding {
    Key(KeyCode),
    Mouse(MouseButton),
    GamepadButton(GamepadButton),
}

impl DigitalBinding {
    #[must_use]
    pub const fn device_kind(self) -> InputSourceKind {
        match self {
            Self::Key(_) | Self::Mouse(_) => InputSourceKind::KeyboardMouse,
            Self::GamepadButton(_) => InputSourceKind::Gamepad,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PhysicalInput {
    Digital(DigitalBinding),
    GamepadAxis(GamepadAxis),
}

impl PhysicalInput {
    #[must_use]
    pub const fn device_kind(self) -> InputSourceKind {
        match self {
            Self::Digital(d) => d.device_kind(),
            Self::GamepadAxis(_) => InputSourceKind::Gamepad,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindingSource {
    Digital(DigitalBinding),
    GamepadAxis {
        axis: GamepadAxis,
        invert: bool,
    },
    CompositeAxis1D {
        negative: DigitalBinding,
        positive: DigitalBinding,
    },
    CompositeAxis2D {
        up: DigitalBinding,
        down: DigitalBinding,
        left: DigitalBinding,
        right: DigitalBinding,
    },
    GamepadStick2D {
        x_axis: GamepadAxis,
        y_axis: GamepadAxis,
        invert_x: bool,
        invert_y: bool,
    },
}

impl BindingSource {
    #[must_use]
    pub fn physical_inputs(&self) -> Vec<PhysicalInput> {
        let mut inputs = match *self {
            Self::Digital(d) => vec![PhysicalInput::Digital(d)],
            Self::GamepadAxis { axis, .. } => vec![PhysicalInput::GamepadAxis(axis)],
            Self::CompositeAxis1D { negative, positive } => vec![
                PhysicalInput::Digital(negative),
                PhysicalInput::Digital(positive),
            ],
            Self::CompositeAxis2D {
                up,
                down,
                left,
                right,
            } => vec![
                PhysicalInput::Digital(up),
                PhysicalInput::Digital(down),
                PhysicalInput::Digital(left),
                PhysicalInput::Digital(right),
            ],
            Self::GamepadStick2D { x_axis, y_axis, .. } => vec![
                PhysicalInput::GamepadAxis(x_axis),
                PhysicalInput::GamepadAxis(y_axis),
            ],
        };
        inputs.sort();
        inputs.dedup();
        inputs
    }

    #[must_use]
    pub const fn device_kind(self) -> InputSourceKind {
        match self {
            Self::Digital(d) => d.device_kind(),
            Self::GamepadAxis { .. } | Self::GamepadStick2D { .. } => InputSourceKind::Gamepad,
            Self::CompositeAxis1D { negative, .. } => negative.device_kind(),
            Self::CompositeAxis2D { up, .. } => up.device_kind(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BindingConflict {
    pub context_id: InputContextId,
    pub existing_action: ActionId,
    pub existing_slot: usize,
    pub existing_source: BindingSource,
    pub conflicting_input: PhysicalInput,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActionBinding {
    pub action: ActionId,
    pub kind: ActionKind,
    pub source: BindingSource,
    pub deadzone: DeadzoneConfig,
}

impl ActionBinding {
    #[must_use]
    pub const fn key(action: ActionId, key: KeyCode) -> Self {
        Self {
            action,
            kind: ActionKind::Digital,
            source: BindingSource::Digital(DigitalBinding::Key(key)),
            deadzone: DeadzoneConfig::none(),
        }
    }

    #[must_use]
    pub const fn mouse(action: ActionId, button: MouseButton) -> Self {
        Self {
            action,
            kind: ActionKind::Digital,
            source: BindingSource::Digital(DigitalBinding::Mouse(button)),
            deadzone: DeadzoneConfig::none(),
        }
    }

    #[must_use]
    pub const fn gamepad_button(action: ActionId, button: GamepadButton) -> Self {
        Self {
            action,
            kind: ActionKind::Digital,
            source: BindingSource::Digital(DigitalBinding::GamepadButton(button)),
            deadzone: DeadzoneConfig::none(),
        }
    }

    #[must_use]
    pub const fn gamepad_axis(
        action: ActionId,
        axis: GamepadAxis,
        invert: bool,
        deadzone: DeadzoneConfig,
    ) -> Self {
        Self {
            action,
            kind: ActionKind::Axis1D,
            source: BindingSource::GamepadAxis { axis, invert },
            deadzone,
        }
    }

    #[must_use]
    pub const fn composite_axis_1d(
        action: ActionId,
        negative: DigitalBinding,
        positive: DigitalBinding,
    ) -> Self {
        Self {
            action,
            kind: ActionKind::Axis1D,
            source: BindingSource::CompositeAxis1D { negative, positive },
            deadzone: DeadzoneConfig::none(),
        }
    }

    #[must_use]
    pub const fn composite_axis_2d(
        action: ActionId,
        up: DigitalBinding,
        down: DigitalBinding,
        left: DigitalBinding,
        right: DigitalBinding,
    ) -> Self {
        Self {
            action,
            kind: ActionKind::Axis2D,
            source: BindingSource::CompositeAxis2D {
                up,
                down,
                left,
                right,
            },
            deadzone: DeadzoneConfig::none(),
        }
    }

    #[must_use]
    pub const fn gamepad_stick_2d(
        action: ActionId,
        x_axis: GamepadAxis,
        y_axis: GamepadAxis,
        invert_x: bool,
        invert_y: bool,
        deadzone: DeadzoneConfig,
    ) -> Self {
        Self {
            action,
            kind: ActionKind::Axis2D,
            source: BindingSource::GamepadStick2D {
                x_axis,
                y_axis,
                invert_x,
                invert_y,
            },
            deadzone,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InputContextId(pub u32);

#[derive(Debug, Clone, PartialEq)]
pub struct InputContext {
    pub id: InputContextId,
    pub name: String,
    pub priority: i32,
    pub blocks_lower_contexts: bool,
    pub bindings: Vec<ActionBinding>,
}

impl InputContext {
    #[must_use]
    pub fn new(
        id: InputContextId,
        name: impl Into<String>,
        priority: i32,
        blocks_lower_contexts: bool,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            priority,
            blocks_lower_contexts,
            bindings: Vec::new(),
        }
    }

    pub fn add_binding(&mut self, binding: ActionBinding) -> &mut Self {
        self.bindings.push(binding);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ActionMap {
    pub(crate) contexts: BTreeMap<InputContextId, InputContext>,
}

impl ActionMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_context(&mut self, context: InputContext) {
        self.contexts.insert(context.id, context);
    }

    #[must_use]
    pub fn context(&self, id: InputContextId) -> Option<&InputContext> {
        self.contexts.get(&id)
    }

    #[must_use]
    pub fn context_mut(&mut self, id: InputContextId) -> Option<&mut InputContext> {
        self.contexts.get_mut(&id)
    }

    #[must_use]
    pub const fn contexts(&self) -> &BTreeMap<InputContextId, InputContext> {
        &self.contexts
    }

    pub fn remove_context(&mut self, id: InputContextId) -> Option<InputContext> {
        self.contexts.remove(&id)
    }

    #[must_use]
    pub fn detect_rebind_conflicts(
        &self,
        context_id: InputContextId,
        target_action: ActionId,
        target_slot: usize,
        new_source: BindingSource,
    ) -> Vec<BindingConflict> {
        let Some(ctx) = self.contexts.get(&context_id) else {
            return Vec::new();
        };
        let candidate_inputs = new_source.physical_inputs();
        let mut slot_counts: BTreeMap<ActionId, usize> = BTreeMap::new();
        let mut conflicts = Vec::new();

        for binding in &ctx.bindings {
            let slot_entry = slot_counts.entry(binding.action).or_insert(0);
            let current_slot = *slot_entry;
            *slot_entry += 1;

            if binding.action == target_action && current_slot == target_slot {
                continue;
            }

            for phys in binding.source.physical_inputs() {
                if candidate_inputs.binary_search(&phys).is_ok() {
                    conflicts.push(BindingConflict {
                        context_id,
                        existing_action: binding.action,
                        existing_slot: current_slot,
                        existing_source: binding.source,
                        conflicting_input: phys,
                    });
                }
            }
        }

        conflicts.sort();
        conflicts.dedup();
        conflicts
    }

    #[must_use]
    pub fn detect_context_conflicts(&self, context_id: InputContextId) -> Vec<BindingConflict> {
        let Some(ctx) = self.contexts.get(&context_id) else {
            return Vec::new();
        };

        let mut per_input: BTreeMap<PhysicalInput, Vec<(ActionId, usize, BindingSource)>> =
            BTreeMap::new();
        let mut slot_counts: BTreeMap<ActionId, usize> = BTreeMap::new();

        for binding in &ctx.bindings {
            let slot_entry = slot_counts.entry(binding.action).or_insert(0);
            let current_slot = *slot_entry;
            *slot_entry += 1;

            for phys in binding.source.physical_inputs() {
                per_input.entry(phys).or_default().push((
                    binding.action,
                    current_slot,
                    binding.source,
                ));
            }
        }

        let mut conflicts = Vec::new();
        for (phys, owners) in per_input {
            if owners.len() > 1 {
                for (action, slot, source) in owners {
                    conflicts.push(BindingConflict {
                        context_id,
                        existing_action: action,
                        existing_slot: slot,
                        existing_source: source,
                        conflicting_input: phys,
                    });
                }
            }
        }

        conflicts.sort();
        conflicts.dedup();
        conflicts
    }

    pub fn rebind_action(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<(), InputError> {
        if !self.contexts.contains_key(&context_id) {
            return Err(InputError::ContextNotFound(context_id));
        }
        let conflicts = self.detect_rebind_conflicts(context_id, action, slot, new_source);
        if !conflicts.is_empty() {
            return Err(InputError::BindingConflict { conflicts });
        }
        self.apply_rebind_unchecked(context_id, action, kind, slot, new_source);
        Ok(())
    }

    pub fn rebind_action_force(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<Vec<BindingConflict>, InputError> {
        if !self.contexts.contains_key(&context_id) {
            return Err(InputError::ContextNotFound(context_id));
        }
        let conflicts = self.detect_rebind_conflicts(context_id, action, slot, new_source);
        self.apply_rebind_unchecked(context_id, action, kind, slot, new_source);
        Ok(conflicts)
    }

    pub fn unbind_action(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
    ) -> Result<bool, InputError> {
        let Some(ctx) = self.contexts.get_mut(&context_id) else {
            return Err(InputError::ContextNotFound(context_id));
        };
        let mut slot_counter = 0usize;
        let mut target_index = None;
        for (idx, binding) in ctx.bindings.iter().enumerate() {
            if binding.action == action {
                if slot_counter == slot {
                    target_index = Some(idx);
                    break;
                }
                slot_counter += 1;
            }
        }
        if let Some(idx) = target_index {
            ctx.bindings.remove(idx);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn restore_defaults(&mut self, defaults: &Self) {
        self.contexts = defaults.contexts.clone();
    }

    #[must_use]
    pub fn bindings_for_action(
        &self,
        context_id: InputContextId,
        action: ActionId,
    ) -> Vec<(usize, &ActionBinding)> {
        let Some(ctx) = self.contexts.get(&context_id) else {
            return Vec::new();
        };
        let mut slot = 0usize;
        let mut out = Vec::new();
        for binding in &ctx.bindings {
            if binding.action == action {
                out.push((slot, binding));
                slot += 1;
            }
        }
        out
    }

    #[must_use]
    pub fn bindings_for_action_on_device(
        &self,
        context_id: InputContextId,
        action: ActionId,
        device: InputSourceKind,
    ) -> Vec<(usize, &ActionBinding)> {
        self.bindings_for_action(context_id, action)
            .into_iter()
            .filter(|(_, binding)| binding.source.device_kind() == device)
            .collect()
    }

    pub fn rebind_action_swap(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<Option<BindingConflict>, InputError> {
        if !self.contexts.contains_key(&context_id) {
            return Err(InputError::ContextNotFound(context_id));
        }
        let conflicts = self.detect_rebind_conflicts(context_id, action, slot, new_source);
        if conflicts.is_empty() {
            self.apply_rebind_unchecked(context_id, action, kind, slot, new_source);
            return Ok(None);
        }

        let unique_owners: BTreeSet<(ActionId, usize)> = conflicts
            .iter()
            .map(|c| (c.existing_action, c.existing_slot))
            .collect();
        if unique_owners.len() != 1 {
            return Err(InputError::BindingConflict { conflicts });
        }

        let Some(&(conflict_action, conflict_slot)) = unique_owners.iter().next() else {
            return Err(InputError::BindingConflict { conflicts });
        };

        let existing_target = self
            .bindings_for_action(context_id, action)
            .into_iter()
            .find(|(s, _)| *s == slot)
            .map(|(_, b)| *b);
        let existing_conflict = self
            .bindings_for_action(context_id, conflict_action)
            .into_iter()
            .find(|(s, _)| *s == conflict_slot)
            .map(|(_, b)| *b);

        let (Some(target_binding), Some(conflict_binding)) = (existing_target, existing_conflict)
        else {
            return Err(InputError::BindingConflict { conflicts });
        };
        if target_binding.kind != kind || conflict_binding.kind != kind {
            return Err(InputError::BindingConflict { conflicts });
        }

        let mut candidate = self.clone();
        candidate.apply_rebind_unchecked(context_id, action, kind, slot, new_source);
        candidate.apply_rebind_unchecked(
            context_id,
            conflict_action,
            conflict_binding.kind,
            conflict_slot,
            target_binding.source,
        );
        if !candidate.detect_context_conflicts(context_id).is_empty() {
            return Err(InputError::BindingConflict { conflicts });
        }

        *self = candidate;
        Ok(conflicts.into_iter().next())
    }

    pub fn rebind_action_clear_conflicts(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<Vec<BindingConflict>, InputError> {
        if !self.contexts.contains_key(&context_id) {
            return Err(InputError::ContextNotFound(context_id));
        }
        let conflicts = self.detect_rebind_conflicts(context_id, action, slot, new_source);
        if conflicts.is_empty() {
            self.apply_rebind_unchecked(context_id, action, kind, slot, new_source);
            return Ok(Vec::new());
        }

        let conflicting_owners: BTreeSet<(ActionId, usize)> = conflicts
            .iter()
            .map(|c| (c.existing_action, c.existing_slot))
            .collect();

        if let Some(ctx) = self.contexts.get_mut(&context_id) {
            let mut slot_counts: BTreeMap<ActionId, usize> = BTreeMap::new();
            let mut target_updated = false;
            let mut kept = Vec::with_capacity(ctx.bindings.len());
            for mut binding in std::mem::take(&mut ctx.bindings) {
                let entry = slot_counts.entry(binding.action).or_insert(0);
                let current_slot = *entry;
                *entry += 1;

                if binding.action == action && current_slot == slot {
                    binding.kind = kind;
                    binding.source = new_source;
                    target_updated = true;
                    kept.push(binding);
                } else if !conflicting_owners.contains(&(binding.action, current_slot)) {
                    kept.push(binding);
                }
            }
            if !target_updated {
                let default_dz = match kind {
                    ActionKind::Digital => DeadzoneConfig::none(),
                    ActionKind::Axis1D | ActionKind::Axis2D => DeadzoneConfig::default(),
                };
                kept.push(ActionBinding {
                    action,
                    kind,
                    source: new_source,
                    deadzone: default_dz,
                });
            }
            ctx.bindings = kept;
        }

        Ok(conflicts)
    }

    pub fn rebind_action_for_device(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        new_source: BindingSource,
    ) -> Result<usize, InputError> {
        if !self.contexts.contains_key(&context_id) {
            return Err(InputError::ContextNotFound(context_id));
        }
        let device = new_source.device_kind();
        let all_slots = self.bindings_for_action(context_id, action);
        let target_slot = all_slots
            .iter()
            .find(|(_, b)| b.source.device_kind() == device)
            .map_or(all_slots.len(), |(slot, _)| *slot);
        self.rebind_action(context_id, action, kind, target_slot, new_source)?;
        Ok(target_slot)
    }

    pub fn restore_context_defaults(
        &mut self,
        context_id: InputContextId,
        defaults: &Self,
    ) -> bool {
        if let Some(def_ctx) = defaults.contexts.get(&context_id) {
            self.contexts.insert(context_id, def_ctx.clone());
            true
        } else {
            false
        }
    }

    pub fn restore_device_defaults(
        &mut self,
        context_id: InputContextId,
        device: InputSourceKind,
        defaults: &Self,
    ) -> bool {
        let Some(def_ctx) = defaults.contexts.get(&context_id) else {
            return false;
        };
        let Some(active_ctx) = self.contexts.get_mut(&context_id) else {
            return false;
        };
        let default_device_bindings: Vec<ActionBinding> = def_ctx
            .bindings
            .iter()
            .filter(|b| b.source.device_kind() == device)
            .copied()
            .collect();
        active_ctx
            .bindings
            .retain(|b| b.source.device_kind() != device);
        active_ctx.bindings.extend(default_device_bindings);
        true
    }

    fn apply_rebind_unchecked(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) {
        let Some(ctx) = self.contexts.get_mut(&context_id) else {
            return;
        };
        let mut slot_counter = 0usize;
        let mut target_index = None;
        for (idx, binding) in ctx.bindings.iter().enumerate() {
            if binding.action == action {
                if slot_counter == slot {
                    target_index = Some(idx);
                    break;
                }
                slot_counter += 1;
            }
        }
        if let Some(idx) = target_index {
            ctx.bindings[idx].kind = kind;
            ctx.bindings[idx].source = new_source;
        } else {
            let default_dz = match kind {
                ActionKind::Digital => DeadzoneConfig::none(),
                ActionKind::Axis1D | ActionKind::Axis2D => DeadzoneConfig::default(),
            };
            ctx.bindings.push(ActionBinding {
                action,
                kind,
                source: new_source,
                deadzone: default_dz,
            });
        }
    }

    pub fn apply_patch(&mut self, patch: &BindingPatch) {
        let mut removals: Vec<&BindingOverride> = Vec::new();
        for op in &patch.overrides {
            if op.new_source.is_none() {
                removals.push(op);
                continue;
            }
            let Some(ctx) = self.contexts.get_mut(&op.context_id) else {
                continue;
            };
            let mut slot_counter = 0usize;
            let mut target_index = None;
            for (idx, binding) in ctx.bindings.iter().enumerate() {
                if binding.action == op.action {
                    if slot_counter == op.slot {
                        target_index = Some(idx);
                        break;
                    }
                    slot_counter += 1;
                }
            }
            if let Some(source) = op.new_source {
                if let Some(idx) = target_index {
                    ctx.bindings[idx].source = source;
                } else {
                    let default_dz = match op.kind {
                        ActionKind::Digital => DeadzoneConfig::none(),
                        ActionKind::Axis1D | ActionKind::Axis2D => DeadzoneConfig::default(),
                    };
                    ctx.bindings.push(ActionBinding {
                        action: op.action,
                        kind: op.kind,
                        source,
                        deadzone: default_dz,
                    });
                }
            }
        }

        removals.sort_by(|a, b| {
            a.context_id
                .cmp(&b.context_id)
                .then_with(|| a.action.cmp(&b.action))
                .then_with(|| b.slot.cmp(&a.slot))
        });
        for op in removals {
            let Some(ctx) = self.contexts.get_mut(&op.context_id) else {
                continue;
            };
            let mut slot_counter = 0usize;
            let mut target_index = None;
            for (idx, binding) in ctx.bindings.iter().enumerate() {
                if binding.action == op.action {
                    if slot_counter == op.slot {
                        target_index = Some(idx);
                        break;
                    }
                    slot_counter += 1;
                }
            }
            if let Some(idx) = target_index {
                ctx.bindings.remove(idx);
            }
        }
    }

    #[must_use]
    pub fn diff_against(&self, base: &Self) -> BindingPatch {
        let mut overrides = Vec::new();
        for (ctx_id, ctx) in &self.contexts {
            let Some(base_ctx) = base.contexts.get(ctx_id) else {
                continue;
            };
            let mut action_ids = BTreeSet::new();
            for b in &base_ctx.bindings {
                action_ids.insert(b.action);
            }
            for b in &ctx.bindings {
                action_ids.insert(b.action);
            }
            for action in action_ids {
                let base_slots: Vec<&ActionBinding> = base_ctx
                    .bindings
                    .iter()
                    .filter(|b| b.action == action)
                    .collect();
                let cur_slots: Vec<&ActionBinding> =
                    ctx.bindings.iter().filter(|b| b.action == action).collect();
                let max_len = base_slots.len().max(cur_slots.len());
                for slot in 0..max_len {
                    match (base_slots.get(slot), cur_slots.get(slot)) {
                        (Some(b), Some(c)) if b.source != c.source => {
                            overrides.push(BindingOverride {
                                context_id: *ctx_id,
                                action,
                                kind: c.kind,
                                slot,
                                new_source: Some(c.source),
                            });
                        }
                        (None, Some(c)) => {
                            overrides.push(BindingOverride {
                                context_id: *ctx_id,
                                action,
                                kind: c.kind,
                                slot,
                                new_source: Some(c.source),
                            });
                        }
                        (Some(b), None) => {
                            overrides.push(BindingOverride {
                                context_id: *ctx_id,
                                action,
                                kind: b.kind,
                                slot,
                                new_source: None,
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
        BindingPatch { overrides }
    }

    #[must_use]
    pub fn to_ron(&self) -> String {
        let mut out = String::from("ActionMap(\n    contexts: [\n");
        for ctx in self.contexts.values() {
            out.push_str("        InputContext(\n");
            out.push_str(&format!("            id: InputContextId({}),\n", ctx.id.0));
            out.push_str(&format!(
                "            name: \"{}\",\n",
                escape_ron_string(&ctx.name)
            ));
            out.push_str(&format!("            priority: {},\n", ctx.priority));
            out.push_str(&format!(
                "            blocks_lower_contexts: {},\n",
                ctx.blocks_lower_contexts
            ));
            out.push_str("            bindings: [\n");
            for binding in &ctx.bindings {
                out.push_str("                ActionBinding(\n");
                out.push_str(&format!(
                    "                    action: ActionId({}),\n",
                    binding.action.0
                ));
                out.push_str(&format!(
                    "                    kind: {},\n",
                    fmt_action_kind(binding.kind)
                ));
                out.push_str(&format!(
                    "                    source: {},\n",
                    fmt_binding_source_ron(binding.source)
                ));
                out.push_str("                    deadzone: DeadzoneConfig(\n");
                out.push_str(&format!(
                    "                        inner: {},\n",
                    fmt_ron_f32(binding.deadzone.inner)
                ));
                out.push_str(&format!(
                    "                        outer: {},\n",
                    fmt_ron_f32(binding.deadzone.outer)
                ));
                out.push_str("                    ),\n");
                out.push_str("                ),\n");
            }
            out.push_str("            ],\n");
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n)\n");
        out
    }

    pub fn from_ron(input: &str) -> Result<Self, InputError> {
        let mut parser = RonParser::new(input);
        let map = parser.parse_action_map()?;
        parser.expect_eof()?;
        Ok(map)
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.contexts.len() as u64);
        for (ctx_id, ctx) in &self.contexts {
            hasher.write_u32(ctx_id.0);
            hasher.write_str(&ctx.name);
            hasher.write_i32(ctx.priority);
            hasher.write_bool(ctx.blocks_lower_contexts);
            hasher.write_u64(ctx.bindings.len() as u64);
            for binding in &ctx.bindings {
                hasher.write_u32(binding.action.0);
                let kind_tag = match binding.kind {
                    ActionKind::Digital => 0,
                    ActionKind::Axis1D => 1,
                    ActionKind::Axis2D => 2,
                };
                hasher.write_bytes(&[kind_tag]);
                write_binding_source_blake3(binding.source, hasher);
                hasher.write_f32(binding.deadzone.inner);
                hasher.write_f32(binding.deadzone.outer);
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ActionRebindProfile {
    defaults: ActionMap,
    active: ActionMap,
}

impl ActionRebindProfile {
    #[must_use]
    pub fn new(defaults: ActionMap) -> Self {
        Self {
            active: defaults.clone(),
            defaults,
        }
    }

    #[must_use]
    pub const fn defaults(&self) -> &ActionMap {
        &self.defaults
    }

    #[must_use]
    pub const fn active(&self) -> &ActionMap {
        &self.active
    }

    #[must_use]
    pub fn detect_conflicts(
        &self,
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
        new_source: BindingSource,
    ) -> Vec<BindingConflict> {
        self.active
            .detect_rebind_conflicts(context_id, action, slot, new_source)
    }

    pub fn rebind(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<(), InputError> {
        self.active
            .rebind_action(context_id, action, kind, slot, new_source)
    }

    pub fn rebind_force(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<Vec<BindingConflict>, InputError> {
        self.active
            .rebind_action_force(context_id, action, kind, slot, new_source)
    }

    pub fn unbind(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
    ) -> Result<bool, InputError> {
        self.active.unbind_action(context_id, action, slot)
    }

    pub fn restore_defaults(&mut self) {
        self.active.restore_defaults(&self.defaults);
    }

    pub fn restore_context_defaults(&mut self, context_id: InputContextId) -> bool {
        self.active
            .restore_context_defaults(context_id, &self.defaults)
    }

    #[must_use]
    pub fn diff_patch(&self) -> BindingPatch {
        self.active.diff_against(&self.defaults)
    }

    pub fn apply_patch(&mut self, patch: &BindingPatch) {
        self.active = self.defaults.clone();
        self.active.apply_patch(patch);
    }

    #[must_use]
    pub fn to_ron(&self) -> String {
        self.active.to_ron()
    }

    pub fn from_ron(defaults: ActionMap, input: &str) -> Result<Self, InputError> {
        let active = ActionMap::from_ron(input)?;
        Ok(Self { defaults, active })
    }

    #[must_use]
    pub fn to_ron_patch(&self) -> String {
        self.diff_patch().to_ron()
    }

    pub fn from_ron_patch(defaults: ActionMap, input: &str) -> Result<Self, InputError> {
        let patch = BindingPatch::from_ron(input)?;
        let mut profile = Self::new(defaults);
        profile.apply_patch(&patch);
        Ok(profile)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputContextStack {
    pub(crate) active_ids: Vec<InputContextId>,
    pub(crate) swallowed_until_released: Vec<DigitalBinding>,
}

impl InputContextStack {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, id: InputContextId) {
        self.active_ids.retain(|existing| *existing != id);
        self.active_ids.push(id);
    }

    pub fn remove(&mut self, id: InputContextId) -> bool {
        let before = self.active_ids.len();
        self.active_ids.retain(|existing| *existing != id);
        self.active_ids.len() != before
    }

    pub fn pop(&mut self) -> Option<InputContextId> {
        self.active_ids.pop()
    }

    #[must_use]
    pub fn is_active(&self, id: InputContextId) -> bool {
        self.active_ids.contains(&id)
    }

    #[must_use]
    pub fn active_ids(&self) -> &[InputContextId] {
        &self.active_ids
    }

    pub fn swallow_until_released(&mut self, binding: DigitalBinding) {
        if let Err(idx) = self.swallowed_until_released.binary_search(&binding) {
            self.swallowed_until_released.insert(idx, binding);
        }
    }

    #[must_use]
    pub fn is_swallowed(&self, binding: DigitalBinding) -> bool {
        self.swallowed_until_released
            .binary_search(&binding)
            .is_ok()
    }

    pub fn release_swallow(&mut self, binding: DigitalBinding) {
        if let Ok(idx) = self.swallowed_until_released.binary_search(&binding) {
            self.swallowed_until_released.remove(idx);
        }
    }

    pub fn clear_swallowed(&mut self) {
        self.swallowed_until_released.clear();
    }

    pub fn replace_active_ids(&mut self, ids: &[InputContextId]) {
        self.active_ids.clear();
        self.active_ids.extend_from_slice(ids);
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.active_ids.len() as u64);
        for id in &self.active_ids {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.swallowed_until_released.len() as u64);
        for &binding in &self.swallowed_until_released {
            write_digital_binding_blake3(binding, hasher);
        }
    }

    #[must_use]
    pub fn resolved_contexts<'a>(&self, map: &'a ActionMap) -> Vec<&'a InputContext> {
        let mut entries: Vec<(i32, usize, &'a InputContext)> = self
            .active_ids
            .iter()
            .enumerate()
            .filter_map(|(order, id)| map.context(*id).map(|ctx| (ctx.priority, order, ctx)))
            .collect();
        entries.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        let mut result = Vec::with_capacity(entries.len());
        for (_, _, ctx) in entries {
            let blocks = ctx.blocks_lower_contexts;
            result.push(ctx);
            if blocks {
                break;
            }
        }
        result
    }

    pub(crate) fn resolved_context_ids_into(
        &self,
        map: &ActionMap,
        scratch_entries: &mut Vec<(i32, usize, InputContextId, bool)>,
        out: &mut Vec<InputContextId>,
    ) {
        scratch_entries.clear();
        for (order, &id) in self.active_ids.iter().enumerate() {
            if let Some(ctx) = map.context(id) {
                scratch_entries.push((ctx.priority, order, id, ctx.blocks_lower_contexts));
            }
        }
        scratch_entries.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        out.clear();
        for &(_, _, id, blocks) in scratch_entries.iter() {
            out.push(id);
            if blocks {
                break;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingOverride {
    pub context_id: InputContextId,
    pub action: ActionId,
    pub kind: ActionKind,
    pub slot: usize,
    pub new_source: Option<BindingSource>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingPatch {
    pub overrides: Vec<BindingOverride>,
}

impl BindingPatch {
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::from("# unbound-engine-input binding patch v1\n");
        for ov in &self.overrides {
            let kind_str = fmt_action_kind(ov.kind);
            let src_str = match ov.new_source {
                None => String::from("Unbound"),
                Some(BindingSource::Digital(d)) => format!("Digital({})", fmt_digital(d)),
                Some(BindingSource::GamepadAxis { axis, invert }) => {
                    format!("GamepadAxis({axis:?},{invert})")
                }
                Some(BindingSource::CompositeAxis1D { negative, positive }) => {
                    format!(
                        "CompositeAxis1D({},{})",
                        fmt_digital(negative),
                        fmt_digital(positive)
                    )
                }
                Some(BindingSource::CompositeAxis2D {
                    up,
                    down,
                    left,
                    right,
                }) => {
                    format!(
                        "CompositeAxis2D({},{},{},{})",
                        fmt_digital(up),
                        fmt_digital(down),
                        fmt_digital(left),
                        fmt_digital(right)
                    )
                }
                Some(BindingSource::GamepadStick2D {
                    x_axis,
                    y_axis,
                    invert_x,
                    invert_y,
                }) => {
                    format!("GamepadStick2D({x_axis:?},{y_axis:?},{invert_x},{invert_y})")
                }
            };
            out.push_str(&format!(
                "ctx={} action={} kind={} slot={} source={}\n",
                ov.context_id.0, ov.action.0, kind_str, ov.slot, src_str
            ));
        }
        out
    }

    pub fn from_text(input: &str) -> Result<Self, InputError> {
        let mut overrides = Vec::new();
        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut ctx_id = None;
            let mut action_id = None;
            let mut kind = None;
            let mut slot = None;
            let mut source = None;

            for token in line.split_whitespace() {
                let Some((k, v)) = token.split_once('=') else {
                    return Err(InputError::InvalidBindingPatch {
                        line: line_no,
                        reason: format!("expected key=value token, found `{token}`"),
                    });
                };
                match k {
                    "ctx" => {
                        let parsed =
                            v.parse::<u32>()
                                .map_err(|_| InputError::InvalidBindingPatch {
                                    line: line_no,
                                    reason: format!("invalid ctx id `{v}`"),
                                })?;
                        ctx_id = Some(InputContextId(parsed));
                    }
                    "action" => {
                        let parsed =
                            v.parse::<u32>()
                                .map_err(|_| InputError::InvalidBindingPatch {
                                    line: line_no,
                                    reason: format!("invalid action id `{v}`"),
                                })?;
                        action_id = Some(ActionId(parsed));
                    }
                    "kind" => {
                        kind = Some(parse_action_kind(v, line_no)?);
                    }
                    "slot" => {
                        let parsed =
                            v.parse::<usize>()
                                .map_err(|_| InputError::InvalidBindingPatch {
                                    line: line_no,
                                    reason: format!("invalid slot `{v}`"),
                                })?;
                        slot = Some(parsed);
                    }
                    "source" => {
                        source = Some(parse_source(v, line_no)?);
                    }
                    other => {
                        return Err(InputError::InvalidBindingPatch {
                            line: line_no,
                            reason: format!("unknown field `{other}`"),
                        });
                    }
                }
            }

            let (Some(context_id), Some(action), Some(kind), Some(slot), Some(new_source)) =
                (ctx_id, action_id, kind, slot, source)
            else {
                return Err(InputError::InvalidBindingPatch {
                    line: line_no,
                    reason: String::from("missing required field(s)"),
                });
            };
            overrides.push(BindingOverride {
                context_id,
                action,
                kind,
                slot,
                new_source,
            });
        }
        Ok(Self { overrides })
    }

    #[must_use]
    pub fn to_ron(&self) -> String {
        let mut out = String::from("BindingPatch(\n    overrides: [\n");
        for ov in &self.overrides {
            out.push_str("        BindingOverride(\n");
            out.push_str(&format!(
                "            context_id: InputContextId({}),\n",
                ov.context_id.0
            ));
            out.push_str(&format!("            action: ActionId({}),\n", ov.action.0));
            out.push_str(&format!(
                "            kind: {},\n",
                fmt_action_kind(ov.kind)
            ));
            out.push_str(&format!("            slot: {},\n", ov.slot));
            let source_ron = match ov.new_source {
                None => String::from("None"),
                Some(src) => format!("Some({})", fmt_binding_source_ron(src)),
            };
            out.push_str(&format!("            new_source: {source_ron},\n"));
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n)\n");
        out
    }

    pub fn from_ron(input: &str) -> Result<Self, InputError> {
        let mut parser = RonParser::new(input);
        let patch = parser.parse_binding_patch()?;
        parser.expect_eof()?;
        Ok(patch)
    }
}

pub(crate) fn fmt_action_kind(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Digital => "Digital",
        ActionKind::Axis1D => "Axis1D",
        ActionKind::Axis2D => "Axis2D",
    }
}

fn parse_action_kind(v: &str, line: usize) -> Result<ActionKind, InputError> {
    match v {
        "Digital" => Ok(ActionKind::Digital),
        "Axis1D" => Ok(ActionKind::Axis1D),
        "Axis2D" => Ok(ActionKind::Axis2D),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("unknown action kind `{v}`"),
        }),
    }
}

fn fmt_digital(d: DigitalBinding) -> String {
    match d {
        DigitalBinding::Key(k) => format!("Key:{k:?}"),
        DigitalBinding::Mouse(m) => format!("Mouse:{m:?}"),
        DigitalBinding::GamepadButton(b) => format!("Pad:{b:?}"),
    }
}

fn fmt_digital_ron(d: DigitalBinding) -> String {
    match d {
        DigitalBinding::Key(k) => format!("Key({k:?})"),
        DigitalBinding::Mouse(m) => format!("Mouse({m:?})"),
        DigitalBinding::GamepadButton(b) => format!("GamepadButton({b:?})"),
    }
}

pub(crate) fn fmt_binding_source_ron(source: BindingSource) -> String {
    match source {
        BindingSource::Digital(d) => format!("Digital({})", fmt_digital_ron(d)),
        BindingSource::GamepadAxis { axis, invert } => {
            format!("GamepadAxis(axis: {axis:?}, invert: {invert})")
        }
        BindingSource::CompositeAxis1D { negative, positive } => format!(
            "CompositeAxis1D(negative: {}, positive: {})",
            fmt_digital_ron(negative),
            fmt_digital_ron(positive)
        ),
        BindingSource::CompositeAxis2D {
            up,
            down,
            left,
            right,
        } => format!(
            "CompositeAxis2D(up: {}, down: {}, left: {}, right: {})",
            fmt_digital_ron(up),
            fmt_digital_ron(down),
            fmt_digital_ron(left),
            fmt_digital_ron(right)
        ),
        BindingSource::GamepadStick2D {
            x_axis,
            y_axis,
            invert_x,
            invert_y,
        } => format!(
            "GamepadStick2D(x_axis: {x_axis:?}, y_axis: {y_axis:?}, invert_x: {invert_x}, invert_y: {invert_y})"
        ),
    }
}

fn fmt_ron_f32(value: f32) -> String {
    let clean = canonical_f32(value);
    let mut s = clean.to_string();
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        s.push_str(".0");
    }
    s
}

pub(crate) fn escape_ron_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> RonParser<'a> {
    pub(crate) fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    pub(crate) fn err(&self, reason: impl Into<String>) -> InputError {
        InputError::InvalidRonConfig {
            line: self.line,
            reason: reason.into(),
        }
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    pub(crate) fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'/'
                && self.bytes[self.pos + 1] == b'/'
            {
                while let Some(b) = self.bump() {
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    pub(crate) fn expect_eof(&mut self) -> Result<(), InputError> {
        self.skip_ws_and_comments();
        if self.pos < self.bytes.len() {
            return Err(self.err("unexpected trailing tokens in RON input"));
        }
        Ok(())
    }

    pub(crate) fn expect_char(&mut self, expected: u8) -> Result<(), InputError> {
        self.skip_ws_and_comments();
        match self.bump() {
            Some(b) if b == expected => Ok(()),
            Some(other) => Err(self.err(format!(
                "expected `{}`, found `{}`",
                expected as char, other as char
            ))),
            None => Err(self.err(format!(
                "unexpected end of input while expecting `{}`",
                expected as char
            ))),
        }
    }

    pub(crate) fn consume_optional_comma(&mut self) {
        self.skip_ws_and_comments();
        if self.peek() == Some(b',') {
            self.bump();
        }
    }

    pub(crate) fn parse_ident(&mut self) -> Result<&'a str, InputError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        Ok(&self.src[start..self.pos])
    }

    pub(crate) fn expect_ident(&mut self, expected: &str) -> Result<(), InputError> {
        let got = self.parse_ident()?;
        if got != expected {
            return Err(self.err(format!("expected `{expected}`, found `{got}`")));
        }
        Ok(())
    }

    pub(crate) fn parse_string(&mut self) -> Result<String, InputError> {
        self.expect_char(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => match self.bump() {
                    Some(b'\\') => out.push('\\'),
                    Some(b'"') => out.push('"'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(other) => {
                        return Err(
                            self.err(format!("unsupported escape sequence `\\{}`", other as char))
                        );
                    }
                    None => return Err(self.err("unterminated escape sequence in string")),
                },
                other => {
                    if other.is_ascii() {
                        out.push(other as char);
                    } else {
                        let start = self.pos - 1;
                        let tail = &self.src[start..];
                        let ch = tail
                            .chars()
                            .next()
                            .ok_or_else(|| self.err("invalid UTF-8 in RON string"))?;
                        out.push(ch);
                        self.pos = start + ch.len_utf8();
                    }
                }
            }
        }
        Err(self.err("unterminated RON string literal"))
    }

    fn parse_number_token(&mut self) -> Result<&'a str, InputError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        if matches!(self.peek(), Some(b'+' | b'-')) {
            self.bump();
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'+' || b == b'-' {
                if (b == b'+' || b == b'-') && self.pos > start {
                    let prev = self.bytes[self.pos - 1];
                    if prev != b'e' && prev != b'E' {
                        break;
                    }
                }
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected numeric literal"));
        }
        Ok(&self.src[start..self.pos])
    }

    pub(crate) fn parse_u32(&mut self) -> Result<u32, InputError> {
        let tok = self.parse_number_token()?;
        tok.parse::<u32>()
            .map_err(|_| self.err(format!("invalid u32 `{tok}`")))
    }

    fn parse_i32(&mut self) -> Result<i32, InputError> {
        let tok = self.parse_number_token()?;
        tok.parse::<i32>()
            .map_err(|_| self.err(format!("invalid i32 `{tok}`")))
    }

    fn parse_usize(&mut self) -> Result<usize, InputError> {
        let tok = self.parse_number_token()?;
        tok.parse::<usize>()
            .map_err(|_| self.err(format!("invalid usize `{tok}`")))
    }

    fn parse_f32(&mut self) -> Result<f32, InputError> {
        let tok = self.parse_number_token()?;
        let val = tok
            .parse::<f32>()
            .map_err(|_| self.err(format!("invalid f32 `{tok}`")))?;
        if !val.is_finite() {
            return Err(self.err(format!("non-finite f32 `{tok}`")));
        }
        Ok(canonical_f32(val))
    }

    fn parse_bool(&mut self) -> Result<bool, InputError> {
        let ident = self.parse_ident()?;
        match ident {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(self.err(format!("expected bool, found `{other}`"))),
        }
    }

    fn parse_context_id(&mut self) -> Result<InputContextId, InputError> {
        self.expect_ident("InputContextId")?;
        self.expect_char(b'(')?;
        let id = self.parse_u32()?;
        self.expect_char(b')')?;
        Ok(InputContextId(id))
    }

    fn parse_action_id(&mut self) -> Result<ActionId, InputError> {
        self.expect_ident("ActionId")?;
        self.expect_char(b'(')?;
        let id = self.parse_u32()?;
        self.expect_char(b')')?;
        Ok(ActionId(id))
    }

    fn parse_action_kind(&mut self) -> Result<ActionKind, InputError> {
        let ident = self.parse_ident()?;
        match ident {
            "Digital" => Ok(ActionKind::Digital),
            "Axis1D" => Ok(ActionKind::Axis1D),
            "Axis2D" => Ok(ActionKind::Axis2D),
            other => Err(self.err(format!("unknown ActionKind `{other}`"))),
        }
    }

    fn parse_digital_binding(&mut self) -> Result<DigitalBinding, InputError> {
        let tag = self.parse_ident()?;
        self.expect_char(b'(')?;
        let val = self.parse_ident()?;
        self.expect_char(b')')?;
        match tag {
            "Key" => parse_key_code(val, self.line)
                .map(DigitalBinding::Key)
                .map_err(|_| self.err(format!("unknown KeyCode `{val}`"))),
            "Mouse" => parse_mouse_button(val, self.line)
                .map(DigitalBinding::Mouse)
                .map_err(|_| self.err(format!("unknown MouseButton `{val}`"))),
            "GamepadButton" => parse_gamepad_button(val, self.line)
                .map(DigitalBinding::GamepadButton)
                .map_err(|_| self.err(format!("unknown GamepadButton `{val}`"))),
            other => Err(self.err(format!("unknown DigitalBinding variant `{other}`"))),
        }
    }

    fn parse_gamepad_axis_ident(&mut self) -> Result<GamepadAxis, InputError> {
        let val = self.parse_ident()?;
        parse_gamepad_axis(val, self.line)
            .map_err(|_| self.err(format!("unknown GamepadAxis `{val}`")))
    }

    fn parse_binding_source(&mut self) -> Result<BindingSource, InputError> {
        let tag = self.parse_ident()?;
        self.expect_char(b'(')?;
        let source = match tag {
            "Digital" => {
                let d = self.parse_digital_binding()?;
                BindingSource::Digital(d)
            }
            "GamepadAxis" => {
                let mut axis = None;
                let mut invert = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_char(b':')?;
                    match field {
                        "axis" => axis = Some(self.parse_gamepad_axis_ident()?),
                        "invert" => invert = Some(self.parse_bool()?),
                        other => {
                            return Err(self.err(format!("unknown GamepadAxis field `{other}`")));
                        }
                    }
                    self.consume_optional_comma();
                }
                let (Some(axis), Some(invert)) = (axis, invert) else {
                    return Err(self.err("missing required GamepadAxis field(s)"));
                };
                BindingSource::GamepadAxis { axis, invert }
            }
            "CompositeAxis1D" => {
                let mut negative = None;
                let mut positive = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_char(b':')?;
                    match field {
                        "negative" => negative = Some(self.parse_digital_binding()?),
                        "positive" => positive = Some(self.parse_digital_binding()?),
                        other => {
                            return Err(
                                self.err(format!("unknown CompositeAxis1D field `{other}`"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                let (Some(negative), Some(positive)) = (negative, positive) else {
                    return Err(self.err("missing required CompositeAxis1D field(s)"));
                };
                BindingSource::CompositeAxis1D { negative, positive }
            }
            "CompositeAxis2D" => {
                let mut up = None;
                let mut down = None;
                let mut left = None;
                let mut right = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_char(b':')?;
                    match field {
                        "up" => up = Some(self.parse_digital_binding()?),
                        "down" => down = Some(self.parse_digital_binding()?),
                        "left" => left = Some(self.parse_digital_binding()?),
                        "right" => right = Some(self.parse_digital_binding()?),
                        other => {
                            return Err(
                                self.err(format!("unknown CompositeAxis2D field `{other}`"))
                            );
                        }
                    }
                    self.consume_optional_comma();
                }
                let (Some(up), Some(down), Some(left), Some(right)) = (up, down, left, right)
                else {
                    return Err(self.err("missing required CompositeAxis2D field(s)"));
                };
                BindingSource::CompositeAxis2D {
                    up,
                    down,
                    left,
                    right,
                }
            }
            "GamepadStick2D" => {
                let mut x_axis = None;
                let mut y_axis = None;
                let mut invert_x = None;
                let mut invert_y = None;
                loop {
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b')') {
                        break;
                    }
                    let field = self.parse_ident()?;
                    self.expect_char(b':')?;
                    match field {
                        "x_axis" => x_axis = Some(self.parse_gamepad_axis_ident()?),
                        "y_axis" => y_axis = Some(self.parse_gamepad_axis_ident()?),
                        "invert_x" => invert_x = Some(self.parse_bool()?),
                        "invert_y" => invert_y = Some(self.parse_bool()?),
                        other => {
                            return Err(self.err(format!("unknown GamepadStick2D field `{other}`")));
                        }
                    }
                    self.consume_optional_comma();
                }
                let (Some(x_axis), Some(y_axis), Some(invert_x), Some(invert_y)) =
                    (x_axis, y_axis, invert_x, invert_y)
                else {
                    return Err(self.err("missing required GamepadStick2D field(s)"));
                };
                BindingSource::GamepadStick2D {
                    x_axis,
                    y_axis,
                    invert_x,
                    invert_y,
                }
            }
            other => {
                return Err(self.err(format!("unknown BindingSource variant `{other}`")));
            }
        };
        self.expect_char(b')')?;
        Ok(source)
    }

    fn parse_deadzone(&mut self) -> Result<DeadzoneConfig, InputError> {
        self.expect_ident("DeadzoneConfig")?;
        self.expect_char(b'(')?;
        let mut inner = None;
        let mut outer = None;
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                break;
            }
            let field = self.parse_ident()?;
            self.expect_char(b':')?;
            match field {
                "inner" => inner = Some(self.parse_f32()?),
                "outer" => outer = Some(self.parse_f32()?),
                other => return Err(self.err(format!("unknown DeadzoneConfig field `{other}`"))),
            }
            self.consume_optional_comma();
        }
        self.expect_char(b')')?;
        let (Some(inner), Some(outer)) = (inner, outer) else {
            return Err(self.err("missing required DeadzoneConfig field(s)"));
        };
        Ok(DeadzoneConfig::new(inner, outer))
    }

    fn parse_action_binding(&mut self) -> Result<ActionBinding, InputError> {
        self.expect_ident("ActionBinding")?;
        self.expect_char(b'(')?;
        let mut action = None;
        let mut kind = None;
        let mut source = None;
        let mut deadzone = None;
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                break;
            }
            let field = self.parse_ident()?;
            self.expect_char(b':')?;
            match field {
                "action" => action = Some(self.parse_action_id()?),
                "kind" => kind = Some(self.parse_action_kind()?),
                "source" => source = Some(self.parse_binding_source()?),
                "deadzone" => deadzone = Some(self.parse_deadzone()?),
                other => return Err(self.err(format!("unknown ActionBinding field `{other}`"))),
            }
            self.consume_optional_comma();
        }
        self.expect_char(b')')?;
        let (Some(action), Some(kind), Some(source), Some(deadzone)) =
            (action, kind, source, deadzone)
        else {
            return Err(self.err("missing required ActionBinding field(s)"));
        };
        Ok(ActionBinding {
            action,
            kind,
            source,
            deadzone,
        })
    }

    fn parse_input_context(&mut self) -> Result<InputContext, InputError> {
        self.expect_ident("InputContext")?;
        self.expect_char(b'(')?;
        let mut id = None;
        let mut name = None;
        let mut priority = None;
        let mut blocks_lower_contexts = None;
        let mut bindings = None;
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                break;
            }
            let field = self.parse_ident()?;
            self.expect_char(b':')?;
            match field {
                "id" => id = Some(self.parse_context_id()?),
                "name" => name = Some(self.parse_string()?),
                "priority" => priority = Some(self.parse_i32()?),
                "blocks_lower_contexts" => blocks_lower_contexts = Some(self.parse_bool()?),
                "bindings" => {
                    self.expect_char(b'[')?;
                    let mut list = Vec::new();
                    loop {
                        self.skip_ws_and_comments();
                        if self.peek() == Some(b']') {
                            break;
                        }
                        list.push(self.parse_action_binding()?);
                        self.consume_optional_comma();
                    }
                    self.expect_char(b']')?;
                    bindings = Some(list);
                }
                other => return Err(self.err(format!("unknown InputContext field `{other}`"))),
            }
            self.consume_optional_comma();
        }
        self.expect_char(b')')?;
        let (Some(id), Some(name), Some(priority), Some(blocks_lower_contexts), Some(bindings)) =
            (id, name, priority, blocks_lower_contexts, bindings)
        else {
            return Err(self.err("missing required InputContext field(s)"));
        };
        Ok(InputContext {
            id,
            name,
            priority,
            blocks_lower_contexts,
            bindings,
        })
    }

    fn parse_action_map(&mut self) -> Result<ActionMap, InputError> {
        self.expect_ident("ActionMap")?;
        self.expect_char(b'(')?;
        let mut map = ActionMap::new();
        let mut saw_contexts = false;
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                break;
            }
            let field = self.parse_ident()?;
            self.expect_char(b':')?;
            match field {
                "contexts" => {
                    self.expect_char(b'[')?;
                    loop {
                        self.skip_ws_and_comments();
                        if self.peek() == Some(b']') {
                            break;
                        }
                        let ctx = self.parse_input_context()?;
                        map.insert_context(ctx);
                        self.consume_optional_comma();
                    }
                    self.expect_char(b']')?;
                    saw_contexts = true;
                }
                other => return Err(self.err(format!("unknown ActionMap field `{other}`"))),
            }
            self.consume_optional_comma();
        }
        self.expect_char(b')')?;
        if !saw_contexts {
            return Err(self.err("missing required `contexts` field in ActionMap"));
        }
        Ok(map)
    }

    pub(crate) fn parse_binding_override(&mut self) -> Result<BindingOverride, InputError> {
        self.expect_ident("BindingOverride")?;
        self.expect_char(b'(')?;
        let mut context_id = None;
        let mut action = None;
        let mut kind = None;
        let mut slot = None;
        let mut new_source = None;
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                break;
            }
            let field = self.parse_ident()?;
            self.expect_char(b':')?;
            match field {
                "context_id" => context_id = Some(self.parse_context_id()?),
                "action" => action = Some(self.parse_action_id()?),
                "kind" => kind = Some(self.parse_action_kind()?),
                "slot" => slot = Some(self.parse_usize()?),
                "new_source" => {
                    let opt = self.parse_ident()?;
                    match opt {
                        "None" => new_source = Some(None),
                        "Some" => {
                            self.expect_char(b'(')?;
                            let src = self.parse_binding_source()?;
                            self.expect_char(b')')?;
                            new_source = Some(Some(src));
                        }
                        other => {
                            return Err(
                                self.err(format!("expected `Some` or `None`, found `{other}`"))
                            );
                        }
                    }
                }
                other => return Err(self.err(format!("unknown BindingOverride field `{other}`"))),
            }
            self.consume_optional_comma();
        }
        self.expect_char(b')')?;
        let (Some(context_id), Some(action), Some(kind), Some(slot), Some(new_source)) =
            (context_id, action, kind, slot, new_source)
        else {
            return Err(self.err("missing required BindingOverride field(s)"));
        };
        Ok(BindingOverride {
            context_id,
            action,
            kind,
            slot,
            new_source,
        })
    }

    fn parse_binding_patch(&mut self) -> Result<BindingPatch, InputError> {
        self.expect_ident("BindingPatch")?;
        self.expect_char(b'(')?;
        let mut overrides = None;
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                break;
            }
            let field = self.parse_ident()?;
            self.expect_char(b':')?;
            match field {
                "overrides" => {
                    self.expect_char(b'[')?;
                    let mut list = Vec::new();
                    loop {
                        self.skip_ws_and_comments();
                        if self.peek() == Some(b']') {
                            break;
                        }
                        list.push(self.parse_binding_override()?);
                        self.consume_optional_comma();
                    }
                    self.expect_char(b']')?;
                    overrides = Some(list);
                }
                other => return Err(self.err(format!("unknown BindingPatch field `{other}`"))),
            }
            self.consume_optional_comma();
        }
        self.expect_char(b')')?;
        let Some(overrides) = overrides else {
            return Err(self.err("missing required `overrides` field in BindingPatch"));
        };
        Ok(BindingPatch { overrides })
    }
}

fn parse_source(raw: &str, line: usize) -> Result<Option<BindingSource>, InputError> {
    if raw == "Unbound" {
        return Ok(None);
    }
    let Some((tag, rest)) = raw.split_once('(') else {
        return Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("malformed source `{raw}`"),
        });
    };
    let Some(inner) = rest.strip_suffix(')') else {
        return Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("unterminated source `{raw}`"),
        });
    };
    let parts: Vec<&str> = inner.split(',').collect();
    match tag {
        "Digital" if parts.len() == 1 => {
            Ok(Some(BindingSource::Digital(parse_digital(parts[0], line)?)))
        }
        "GamepadAxis" if parts.len() == 2 => Ok(Some(BindingSource::GamepadAxis {
            axis: parse_gamepad_axis(parts[0], line)?,
            invert: parse_bool(parts[1], line)?,
        })),
        "CompositeAxis1D" if parts.len() == 2 => Ok(Some(BindingSource::CompositeAxis1D {
            negative: parse_digital(parts[0], line)?,
            positive: parse_digital(parts[1], line)?,
        })),
        "CompositeAxis2D" if parts.len() == 4 => Ok(Some(BindingSource::CompositeAxis2D {
            up: parse_digital(parts[0], line)?,
            down: parse_digital(parts[1], line)?,
            left: parse_digital(parts[2], line)?,
            right: parse_digital(parts[3], line)?,
        })),
        "GamepadStick2D" if parts.len() == 4 => Ok(Some(BindingSource::GamepadStick2D {
            x_axis: parse_gamepad_axis(parts[0], line)?,
            y_axis: parse_gamepad_axis(parts[1], line)?,
            invert_x: parse_bool(parts[2], line)?,
            invert_y: parse_bool(parts[3], line)?,
        })),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("invalid source specification `{raw}`"),
        }),
    }
}

fn parse_bool(raw: &str, line: usize) -> Result<bool, InputError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("invalid bool `{raw}`"),
        }),
    }
}

fn parse_digital(raw: &str, line: usize) -> Result<DigitalBinding, InputError> {
    let Some((prefix, val)) = raw.split_once(':') else {
        return Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("invalid digital binding `{raw}`"),
        });
    };
    match prefix {
        "Key" => Ok(DigitalBinding::Key(parse_key_code(val, line)?)),
        "Mouse" => Ok(DigitalBinding::Mouse(parse_mouse_button(val, line)?)),
        "Pad" => Ok(DigitalBinding::GamepadButton(parse_gamepad_button(
            val, line,
        )?)),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("unknown digital prefix `{prefix}`"),
        }),
    }
}

fn parse_key_code(val: &str, line: usize) -> Result<KeyCode, InputError> {
    match val {
        "KeyA" => Ok(KeyCode::KeyA),
        "KeyB" => Ok(KeyCode::KeyB),
        "KeyC" => Ok(KeyCode::KeyC),
        "KeyD" => Ok(KeyCode::KeyD),
        "KeyE" => Ok(KeyCode::KeyE),
        "KeyF" => Ok(KeyCode::KeyF),
        "KeyG" => Ok(KeyCode::KeyG),
        "KeyH" => Ok(KeyCode::KeyH),
        "KeyI" => Ok(KeyCode::KeyI),
        "KeyJ" => Ok(KeyCode::KeyJ),
        "KeyK" => Ok(KeyCode::KeyK),
        "KeyL" => Ok(KeyCode::KeyL),
        "KeyM" => Ok(KeyCode::KeyM),
        "KeyN" => Ok(KeyCode::KeyN),
        "KeyO" => Ok(KeyCode::KeyO),
        "KeyP" => Ok(KeyCode::KeyP),
        "KeyQ" => Ok(KeyCode::KeyQ),
        "KeyR" => Ok(KeyCode::KeyR),
        "KeyS" => Ok(KeyCode::KeyS),
        "KeyT" => Ok(KeyCode::KeyT),
        "KeyU" => Ok(KeyCode::KeyU),
        "KeyV" => Ok(KeyCode::KeyV),
        "KeyW" => Ok(KeyCode::KeyW),
        "KeyX" => Ok(KeyCode::KeyX),
        "KeyY" => Ok(KeyCode::KeyY),
        "KeyZ" => Ok(KeyCode::KeyZ),
        "Digit0" => Ok(KeyCode::Digit0),
        "Digit1" => Ok(KeyCode::Digit1),
        "Digit2" => Ok(KeyCode::Digit2),
        "Digit3" => Ok(KeyCode::Digit3),
        "Digit4" => Ok(KeyCode::Digit4),
        "Digit5" => Ok(KeyCode::Digit5),
        "Digit6" => Ok(KeyCode::Digit6),
        "Digit7" => Ok(KeyCode::Digit7),
        "Digit8" => Ok(KeyCode::Digit8),
        "Digit9" => Ok(KeyCode::Digit9),
        "Space" => Ok(KeyCode::Space),
        "Enter" => Ok(KeyCode::Enter),
        "Escape" => Ok(KeyCode::Escape),
        "Tab" => Ok(KeyCode::Tab),
        "Backspace" => Ok(KeyCode::Backspace),
        "ShiftLeft" => Ok(KeyCode::ShiftLeft),
        "ShiftRight" => Ok(KeyCode::ShiftRight),
        "ControlLeft" => Ok(KeyCode::ControlLeft),
        "ControlRight" => Ok(KeyCode::ControlRight),
        "AltLeft" => Ok(KeyCode::AltLeft),
        "AltRight" => Ok(KeyCode::AltRight),
        "ArrowUp" => Ok(KeyCode::ArrowUp),
        "ArrowDown" => Ok(KeyCode::ArrowDown),
        "ArrowLeft" => Ok(KeyCode::ArrowLeft),
        "ArrowRight" => Ok(KeyCode::ArrowRight),
        "F1" => Ok(KeyCode::F1),
        "F2" => Ok(KeyCode::F2),
        "F3" => Ok(KeyCode::F3),
        "F4" => Ok(KeyCode::F4),
        "F5" => Ok(KeyCode::F5),
        "F6" => Ok(KeyCode::F6),
        "F7" => Ok(KeyCode::F7),
        "F8" => Ok(KeyCode::F8),
        "F9" => Ok(KeyCode::F9),
        "F10" => Ok(KeyCode::F10),
        "F11" => Ok(KeyCode::F11),
        "F12" => Ok(KeyCode::F12),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("unknown KeyCode `{val}`"),
        }),
    }
}

fn parse_mouse_button(val: &str, line: usize) -> Result<MouseButton, InputError> {
    match val {
        "Left" => Ok(MouseButton::Left),
        "Right" => Ok(MouseButton::Right),
        "Middle" => Ok(MouseButton::Middle),
        "Back" => Ok(MouseButton::Back),
        "Forward" => Ok(MouseButton::Forward),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("unknown MouseButton `{val}`"),
        }),
    }
}

fn parse_gamepad_button(val: &str, line: usize) -> Result<GamepadButton, InputError> {
    match val {
        "South" => Ok(GamepadButton::South),
        "East" => Ok(GamepadButton::East),
        "North" => Ok(GamepadButton::North),
        "West" => Ok(GamepadButton::West),
        "LeftBumper" => Ok(GamepadButton::LeftBumper),
        "RightBumper" => Ok(GamepadButton::RightBumper),
        "LeftTrigger" => Ok(GamepadButton::LeftTrigger),
        "RightTrigger" => Ok(GamepadButton::RightTrigger),
        "Select" => Ok(GamepadButton::Select),
        "Start" => Ok(GamepadButton::Start),
        "Mode" => Ok(GamepadButton::Mode),
        "LeftThumb" => Ok(GamepadButton::LeftThumb),
        "RightThumb" => Ok(GamepadButton::RightThumb),
        "DPadUp" => Ok(GamepadButton::DPadUp),
        "DPadDown" => Ok(GamepadButton::DPadDown),
        "DPadLeft" => Ok(GamepadButton::DPadLeft),
        "DPadRight" => Ok(GamepadButton::DPadRight),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("unknown GamepadButton `{val}`"),
        }),
    }
}

fn parse_gamepad_axis(val: &str, line: usize) -> Result<GamepadAxis, InputError> {
    match val {
        "LeftStickX" => Ok(GamepadAxis::LeftStickX),
        "LeftStickY" => Ok(GamepadAxis::LeftStickY),
        "RightStickX" => Ok(GamepadAxis::RightStickX),
        "RightStickY" => Ok(GamepadAxis::RightStickY),
        "LeftTrigger" => Ok(GamepadAxis::LeftTrigger),
        "RightTrigger" => Ok(GamepadAxis::RightTrigger),
        "DPadX" => Ok(GamepadAxis::DPadX),
        "DPadY" => Ok(GamepadAxis::DPadY),
        _ => Err(InputError::InvalidBindingPatch {
            line,
            reason: format!("unknown GamepadAxis `{val}`"),
        }),
    }
}

fn write_digital_binding_blake3(binding: DigitalBinding, hasher: &mut Blake3Hasher) {
    match binding {
        DigitalBinding::Key(code) => {
            hasher.write_bytes(&[0]);
            hasher.write_u32(code as u32);
        }
        DigitalBinding::Mouse(btn) => {
            hasher.write_bytes(&[1]);
            hasher.write_u32(btn as u32);
        }
        DigitalBinding::GamepadButton(btn) => {
            hasher.write_bytes(&[2]);
            hasher.write_u32(btn as u32);
        }
    }
}

fn write_binding_source_blake3(source: BindingSource, hasher: &mut Blake3Hasher) {
    match source {
        BindingSource::Digital(d) => {
            hasher.write_bytes(&[0]);
            write_digital_binding_blake3(d, hasher);
        }
        BindingSource::GamepadAxis { axis, invert } => {
            hasher.write_bytes(&[1]);
            hasher.write_u32(axis as u32);
            hasher.write_bool(invert);
        }
        BindingSource::CompositeAxis1D { negative, positive } => {
            hasher.write_bytes(&[2]);
            write_digital_binding_blake3(negative, hasher);
            write_digital_binding_blake3(positive, hasher);
        }
        BindingSource::CompositeAxis2D {
            up,
            down,
            left,
            right,
        } => {
            hasher.write_bytes(&[3]);
            write_digital_binding_blake3(up, hasher);
            write_digital_binding_blake3(down, hasher);
            write_digital_binding_blake3(left, hasher);
            write_digital_binding_blake3(right, hasher);
        }
        BindingSource::GamepadStick2D {
            x_axis,
            y_axis,
            invert_x,
            invert_y,
        } => {
            hasher.write_bytes(&[4]);
            hasher.write_u32(x_axis as u32);
            hasher.write_u32(y_axis as u32);
            hasher.write_bool(invert_x);
            hasher.write_bool(invert_y);
        }
    }
}
