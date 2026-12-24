//! Action Map, context priority stack, swallowed-until-released protection, and differential remapping.

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::Blake3Hasher;

use crate::error::InputError;
use crate::types::{ActionId, DeadzoneConfig, GamepadAxis, GamepadButton, KeyCode, MouseButton};

/// Logical kind of an action binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionKind {
    Digital,
    Axis1D,
    Axis2D,
}

/// A single digital physical input source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigitalBinding {
    Key(KeyCode),
    Mouse(MouseButton),
    GamepadButton(GamepadButton),
}

/// Physical source mapped to a semantic action.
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

/// One concrete binding entry inside an `InputContext`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActionBinding {
    pub action: ActionId,
    pub kind: ActionKind,
    pub source: BindingSource,
    pub deadzone: DeadzoneConfig,
}

impl ActionBinding {
    /// Creates a digital binding for a keyboard key.
    #[must_use]
    pub const fn key(action: ActionId, key: KeyCode) -> Self {
        Self {
            action,
            kind: ActionKind::Digital,
            source: BindingSource::Digital(DigitalBinding::Key(key)),
            deadzone: DeadzoneConfig::none(),
        }
    }

    /// Creates a digital binding for a mouse button.
    #[must_use]
    pub const fn mouse(action: ActionId, button: MouseButton) -> Self {
        Self {
            action,
            kind: ActionKind::Digital,
            source: BindingSource::Digital(DigitalBinding::Mouse(button)),
            deadzone: DeadzoneConfig::none(),
        }
    }

    /// Creates a digital binding for a gamepad button.
    #[must_use]
    pub const fn gamepad_button(action: ActionId, button: GamepadButton) -> Self {
        Self {
            action,
            kind: ActionKind::Digital,
            source: BindingSource::Digital(DigitalBinding::GamepadButton(button)),
            deadzone: DeadzoneConfig::none(),
        }
    }

    /// Creates a 1D analog axis binding with deadzone filtering.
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

    /// Creates a 1D composite axis from two digital bindings.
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

    /// Creates a 2D composite axis (e.g. WASD or arrow keys) with diagonal normalization.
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

    /// Creates a 2D gamepad stick binding with radial deadzone and unit-circle clamping.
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

/// Deterministic identifier for an input context (e.g. Gameplay, Menu, Dialogue).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InputContextId(pub u32);

/// Named group of bindings with a priority level and optional lower-layer blocking.
#[derive(Debug, Clone, PartialEq)]
pub struct InputContext {
    pub id: InputContextId,
    pub name: String,
    pub priority: i32,
    pub blocks_lower_contexts: bool,
    pub bindings: Vec<ActionBinding>,
}

impl InputContext {
    /// Creates an empty input context.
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

    /// Appends a binding to this context.
    pub fn add_binding(&mut self, binding: ActionBinding) -> &mut Self {
        self.bindings.push(binding);
        self
    }
}

/// Collection of all configured `InputContext` definitions.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ActionMap {
    contexts: BTreeMap<InputContextId, InputContext>,
}

impl ActionMap {
    /// Creates an empty `ActionMap`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces an `InputContext`.
    pub fn insert_context(&mut self, context: InputContext) {
        self.contexts.insert(context.id, context);
    }

    /// Returns an immutable reference to a context by ID.
    #[must_use]
    pub fn context(&self, id: InputContextId) -> Option<&InputContext> {
        self.contexts.get(&id)
    }

    /// Returns a mutable reference to a context by ID.
    #[must_use]
    pub fn context_mut(&mut self, id: InputContextId) -> Option<&mut InputContext> {
        self.contexts.get_mut(&id)
    }

    /// Removes a context by ID.
    pub fn remove_context(&mut self, id: InputContextId) -> Option<InputContext> {
        self.contexts.remove(&id)
    }

    /// Applies a differential `BindingPatch` onto this `ActionMap`.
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
                    ctx.bindings.push(ActionBinding {
                        action: op.action,
                        kind: op.kind,
                        source,
                        deadzone: DeadzoneConfig::default(),
                    });
                }
            }
        }

        // Remove unbound slots in descending slot order to prevent index shifting.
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

    /// Computes a minimal differential `BindingPatch` that transforms `base` into `self`.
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

    /// Feeds this `ActionMap` into a `Blake3Hasher` in canonical deterministic order.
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

/// Active context priority stack with `swallowed_until_released` protection against input leak.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputContextStack {
    active_ids: Vec<InputContextId>,
    swallowed_until_released: BTreeSet<DigitalBinding>,
}

impl InputContextStack {
    /// Creates an empty context stack.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Activates a context if not already active (or moves it to the top of insertion order).
    pub fn push(&mut self, id: InputContextId) {
        self.active_ids.retain(|existing| *existing != id);
        self.active_ids.push(id);
    }

    /// Deactivates a specific context.
    pub fn remove(&mut self, id: InputContextId) -> bool {
        let before = self.active_ids.len();
        self.active_ids.retain(|existing| *existing != id);
        self.active_ids.len() != before
    }

    /// Pops the most recently pushed context.
    pub fn pop(&mut self) -> Option<InputContextId> {
        self.active_ids.pop()
    }

    /// Returns whether a context is currently active.
    #[must_use]
    pub fn is_active(&self, id: InputContextId) -> bool {
        self.active_ids.contains(&id)
    }

    /// Returns active context IDs in insertion order.
    #[must_use]
    pub fn active_ids(&self) -> &[InputContextId] {
        &self.active_ids
    }

    /// Marks a physical digital binding as swallowed until it is physically released.
    ///
    /// Prevents a button press that closed a modal UI context from leaking into gameplay
    /// beneath on the same or subsequent ticks while still held.
    pub fn swallow_until_released(&mut self, binding: DigitalBinding) {
        self.swallowed_until_released.insert(binding);
    }

    /// Returns `true` if the binding is currently swallowed.
    #[must_use]
    pub fn is_swallowed(&self, binding: DigitalBinding) -> bool {
        self.swallowed_until_released.contains(&binding)
    }

    /// Releases swallow lock once the physical button has been released.
    pub fn release_swallow(&mut self, binding: DigitalBinding) {
        self.swallowed_until_released.remove(&binding);
    }

    /// Clears all swallow locks (used on PIE exit/reset).
    pub fn clear_swallowed(&mut self) {
        self.swallowed_until_released.clear();
    }

    /// Replaces the active context stack with the provided IDs (used on PIE snapshot restore).
    pub fn replace_active_ids(&mut self, ids: &[InputContextId]) {
        self.active_ids.clear();
        self.active_ids.extend_from_slice(ids);
    }

    /// Feeds the active context stack and swallowed bindings into a `Blake3Hasher`.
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

    /// Returns active contexts ordered from highest priority to lowest priority.
    ///
    /// Stops collecting once a context with `blocks_lower_contexts == true` is encountered.
    #[must_use]
    pub fn resolved_contexts<'a>(&self, map: &'a ActionMap) -> Vec<&'a InputContext> {
        let mut entries: Vec<(i32, usize, &'a InputContext)> = self
            .active_ids
            .iter()
            .enumerate()
            .filter_map(|(order, id)| map.context(*id).map(|ctx| (ctx.priority, order, ctx)))
            .collect();
        entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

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
}

/// One differential binding override entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingOverride {
    pub context_id: InputContextId,
    pub action: ActionId,
    pub kind: ActionKind,
    pub slot: usize,
    pub new_source: Option<BindingSource>,
}

/// Sparse differential remapping patch serializable in a deterministic line-based text format.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingPatch {
    pub overrides: Vec<BindingOverride>,
}

impl BindingPatch {
    /// Serializes this patch into a deterministic, human-readable text format.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::from("# unbound-engine-input binding patch v1\n");
        for ov in &self.overrides {
            let kind_str = match ov.kind {
                ActionKind::Digital => "Digital",
                ActionKind::Axis1D => "Axis1D",
                ActionKind::Axis2D => "Axis2D",
            };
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

    /// Parses a differential binding patch produced by `BindingPatch::to_text`.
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
                        kind = Some(match v {
                            "Digital" => ActionKind::Digital,
                            "Axis1D" => ActionKind::Axis1D,
                            "Axis2D" => ActionKind::Axis2D,
                            _ => {
                                return Err(InputError::InvalidBindingPatch {
                                    line: line_no,
                                    reason: format!("unknown action kind `{v}`"),
                                });
                            }
                        });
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
}

fn fmt_digital(d: DigitalBinding) -> String {
    match d {
        DigitalBinding::Key(k) => format!("Key:{k:?}"),
        DigitalBinding::Mouse(m) => format!("Mouse:{m:?}"),
        DigitalBinding::GamepadButton(b) => format!("Pad:{b:?}"),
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
