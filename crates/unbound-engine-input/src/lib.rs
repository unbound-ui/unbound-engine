//! `unbound-engine-input`: L1 Action Map, optional `gilrs 0.11.2` gamepad backend,
//! frame-rate-independent `PendingInputQueue`, integer-tick `ActionBuffer`,
//! deterministic `ChordComboRecognizer`, sparse `.replay` with 6-layer
//! `LayeredWorldHash` checkpoints, and `PieParticipant` zero-leak lifecycle.

pub mod accessibility;
pub mod action_map;
pub mod combo;
pub mod conflict_matrix;
pub mod error;
pub mod gamepad;
pub mod macro_injector;
pub mod queue;
pub mod replay;
pub mod replay_codec;
pub mod types;

pub use accessibility::{
    DeadzonePreset, DeadzoneShape, HoldToToggleRule, InputAccessibilityLayer, ResponseCurve,
    StickResponseConfig, ToggleFocusPolicy,
};
pub use action_map::{
    ActionBinding, ActionKind, ActionMap, ActionRebindProfile, BindingConflict, BindingOverride,
    BindingPatch, BindingSource, DigitalBinding, InputContext, InputContextId, InputContextStack,
    PhysicalInput,
};
pub use combo::{
    ChordComboRecognizer, ChordDefinition, ChordMatch, ComboId, ComboMatch, ComboRecognizer,
    ComboRule, ComboSequence, DEFAULT_COMBO_HISTORY_CAPACITY, DEFAULT_INPUT_BUFFER_WINDOW_TICKS,
    InputDispatchResult,
};
pub use conflict_matrix::{
    BindingConflictEntry, BindingConflictMatrix, BindingRelationKind, ContextBindingRef,
    analyze_all_context_conflicts, analyze_binding_conflicts,
};
pub use error::InputError;
#[cfg(feature = "gamepad")]
pub use gamepad::GilrsBackend;
pub use gamepad::{GamepadBackend, NullGamepadBackend, RumbleHandle, RumbleSpec};
pub use macro_injector::{InputMacroStep, InputScriptPlayer, sanitize_raw_input_event};
pub use queue::{
    ActionBuffer, InputSource, LiveInputSource, PendingInputQueue, RawInputEvent,
    ScriptedInputSource,
};
pub use replay::{
    DEFAULT_INPUT_WINDOW_PRE_TICKS, DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS,
    DivergenceBracket, ExactTickDivergence, REPLAY_FORMAT_VERSION, REPLAY_FORMAT_VERSION_V1,
    REPLAY_FORMAT_VERSION_V2, REPLAY_MAGIC, ReplayCheckpoint, ReplayDeltaFrame,
    ReplayDivergenceTracker, ReplayFile, ReplayHeader, ReplayInputWindowEntry, ReplayPlayer,
    ReplayRecorder, ReplayStats, bisect_divergent_tick, fold_blake3_to_u64,
    locate_divergence_bracket,
};
pub use replay_codec::{
    INPUT_STREAM_MAGIC, INPUT_STREAM_VERSION, InputReplayCodec, InputStreamHeader,
    MAX_INPUT_STREAM_EVENTS, TickInputEvent,
};
pub use types::{
    ActionId, ActionSnapshot, ActionValue, AnalogDeadzoneConfig, DeadzoneConfig, DigitalState,
    GamepadAxis, GamepadButton, GamepadId, InputSourceKind, KeyCode, MouseButton,
    apply_axis1d_deadzone, apply_radial_deadzone_and_normalize, canonical_f32,
};

use unbound_engine_core::{
    Blake3Hasher, DeterministicHasher, EngineApp, PieParticipant, Plugin, Stage,
};

/// Default execution order for the input sampling system inside `Stage::FixedUpdate`.
pub const INPUT_SYSTEM_ORDER: i32 = -1000;

/// Marker type for the L1 input subsystem (preserved for facade compatibility).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InputSubsystem;

/// Captured editor-mode input configuration restored when exiting PIE.
#[derive(Debug, Clone)]
struct InputPieSnapshot {
    action_map: ActionMap,
    active_context_ids: Vec<InputContextId>,
    active_source: InputSourceKind,
    chord_combo: ChordComboRecognizer,
    accessibility: InputAccessibilityLayer,
}

/// Primary L1 input resource stored inside `EngineApp::resources()`.
#[derive(Debug, Clone, Default)]
pub struct InputRuntime {
    pub action_map: ActionMap,
    pub context_stack: InputContextStack,
    pub queue: PendingInputQueue,
    pub buffer: ActionBuffer,
    pub chord_combo: ChordComboRecognizer,
    pub accessibility: InputAccessibilityLayer,
    pub current_snapshot: ActionSnapshot,
    pie_snapshot: Option<InputPieSnapshot>,
}

impl InputRuntime {
    /// Creates a new `InputRuntime` with the provided `ActionMap` and `InputContextStack`.
    #[must_use]
    pub fn new(action_map: ActionMap, context_stack: InputContextStack) -> Self {
        Self {
            action_map,
            context_stack,
            queue: PendingInputQueue::new(),
            buffer: ActionBuffer::new(),
            chord_combo: ChordComboRecognizer::new(),
            accessibility: InputAccessibilityLayer::new(),
            current_snapshot: ActionSnapshot::default(),
            pie_snapshot: None,
        }
    }

    /// Appends a raw event to the `PendingInputQueue`.
    pub fn push_raw(&mut self, event: RawInputEvent) {
        self.queue.push(event);
    }

    /// Appends a window focus-loss event that synthesizes release edges for all held inputs.
    pub fn on_focus_lost(&mut self) {
        self.queue.push_focus_lost();
    }

    /// Appends a window focus-gained event.
    pub fn on_focus_gained(&mut self) {
        self.queue.push_focus_gained();
    }

    /// Polls all queued events from a `GamepadBackend` into the `PendingInputQueue`.
    pub fn poll_gamepad_backend(&mut self, backend: &mut dyn GamepadBackend) -> usize {
        let mut events = Vec::new();
        let count = backend.poll_events(&mut events);
        self.queue.extend(events);
        count
    }

    /// Consumes the queue for a single fixed simulation tick and updates `ActionBuffer`.
    pub fn step_fixed_tick(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
    ) -> &ActionSnapshot {
        let mut snapshot = self.queue.consume_for_tick(
            tick,
            is_first_fixed_tick_in_frame,
            &self.action_map,
            &mut self.context_stack,
        );
        if !self.accessibility.is_pristine() {
            let focus_lost = self.queue.last_tick_lost_focus();
            self.accessibility.apply_snapshot(&mut snapshot, focus_lost);
        }
        self.buffer.record_snapshot(&snapshot);
        self.current_snapshot = snapshot;
        &self.current_snapshot
    }

    /// Consumes the queue for a single fixed simulation tick, updates `ActionBuffer`, and
    /// resolves `chord_combo` chords, combo sequences, and unconsumed single actions.
    pub fn step_fixed_tick_with_dispatch(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
    ) -> InputDispatchResult {
        let _ = self.step_fixed_tick(tick, is_first_fixed_tick_in_frame);
        self.chord_combo.feed_snapshot(&self.current_snapshot)
    }

    /// Clears transient queues, buffers, chord/combo history, edge states, and swallowed keys
    /// (used on PIE exit/reset).
    ///
    /// When a PIE snapshot was captured beforehand via [`PieParticipant::capture_pie_snapshot`],
    /// any temporary contexts pushed onto `context_stack` during PIE are also stripped immediately.
    pub fn reset_pie_state(&mut self) {
        self.queue.reset_pie_state();
        self.buffer.clear();
        self.chord_combo.reset_for_pie();
        self.accessibility.reset_for_pie();
        self.context_stack.clear_swallowed();
        self.current_snapshot = ActionSnapshot::default();
        if let Some(ref snapshot) = self.pie_snapshot {
            self.context_stack
                .replace_active_ids(&snapshot.active_context_ids);
        }
    }

    /// Returns the number of unconsumed raw input events in `PendingInputQueue`.
    #[must_use]
    pub fn pending_queue_len(&self) -> usize {
        self.queue.pending_queue_len()
    }

    /// Computes a deterministic 64-bit hash covering queue, buffer, and current snapshot state.
    #[must_use]
    pub fn runtime_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.queue.state_hash());
        hasher.write_u64(self.buffer.state_hash());
        hasher.write_u64(self.current_snapshot.canonical_hash());
        if !self.chord_combo.is_pristine() {
            hasher.write_u64(self.chord_combo.state_hash_u64());
        }
        if !self.accessibility.is_pristine() {
            hasher.write_u64(self.accessibility.state_hash_u64());
        }
        hasher.finish()
    }

    /// Computes the deterministic 32-byte `BLAKE3` hash for the `HashLayer::Input` layer.
    #[must_use]
    pub fn input_layer_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.action_map.write_blake3(&mut hasher);
        self.context_stack.write_blake3(&mut hasher);
        self.queue.write_blake3(&mut hasher);
        self.buffer.write_blake3(&mut hasher);
        self.current_snapshot.write_blake3(&mut hasher);
        if !self.chord_combo.is_pristine() {
            self.chord_combo.write_blake3(&mut hasher);
        }
        if !self.accessibility.is_pristine() {
            self.accessibility.write_blake3(&mut hasher);
        }
        hasher.finalize()
    }
}

impl PieParticipant for InputRuntime {
    fn participant_name(&self) -> &'static str {
        "input"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(InputPieSnapshot {
            action_map: self.action_map.clone(),
            active_context_ids: self.context_stack.active_ids().to_vec(),
            active_source: self.queue.active_source(),
            chord_combo: self.chord_combo.clone(),
            accessibility: self.accessibility.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        InputRuntime::reset_pie_state(self);
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.action_map = snapshot.action_map;
            self.context_stack
                .replace_active_ids(&snapshot.active_context_ids);
            self.context_stack.clear_swallowed();
            self.queue.set_active_source(snapshot.active_source);
            self.chord_combo = snapshot.chord_combo;
            self.chord_combo.reset_for_pie();
            self.accessibility = snapshot.accessibility;
            self.accessibility.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.input_layer_hash()
    }
}

/// Registers `InputRuntime` and its `FixedUpdate` sampling system into an `EngineApp`.
#[derive(Debug, Default)]
pub struct InputPlugin {
    initial_runtime: Option<InputRuntime>,
}

impl InputPlugin {
    /// Creates an `InputPlugin` with a default empty `InputRuntime`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an `InputPlugin` pre-populated with a configured `InputRuntime`.
    #[must_use]
    pub fn with_runtime(runtime: InputRuntime) -> Self {
        Self {
            initial_runtime: Some(runtime),
        }
    }
}

impl Plugin for InputPlugin {
    fn name(&self) -> &'static str {
        "unbound-engine-input"
    }

    fn build(&self, app: &mut EngineApp) {
        let runtime = self.initial_runtime.clone().unwrap_or_default();
        app.insert_resource(runtime);
        app.add_system_with_order(
            Stage::FixedUpdate,
            INPUT_SYSTEM_ORDER,
            "input_consume_pending_queue",
            |ctx| {
                if let Some(input) = ctx.resources.get_mut::<InputRuntime>() {
                    input.step_fixed_tick(ctx.time.tick, ctx.time.is_first_fixed_tick_in_frame);
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_core::Vec2;

    #[test]
    fn axis2d_radial_deadzone_and_diagonal_normalization() {
        let dz = DeadzoneConfig::new(0.2, 0.9);

        // Inside radial deadzone -> exact zero.
        let inside = apply_radial_deadzone_and_normalize(Vec2::new(0.1, 0.1), dz);
        assert_eq!(inside, Vec2::ZERO);

        // Diagonal keyboard input (1.0, 1.0) has raw length sqrt(2) > 1.0; must normalize to <= 1.0.
        let diag = apply_radial_deadzone_and_normalize(Vec2::new(1.0, 1.0), DeadzoneConfig::none());
        assert!((diag.length() - 1.0).abs() < 1e-5);
        assert!((diag.x - diag.y).abs() < 1e-5);

        // Mid-range radial stick scales smoothly between inner and outer.
        let mid = apply_radial_deadzone_and_normalize(Vec2::new(0.55, 0.0), dz);
        assert!((mid.x - 0.5).abs() < 1e-5);
        assert_eq!(mid.y, 0.0);

        // Non-finite input produces safe zero without panic.
        let nan_vec = apply_radial_deadzone_and_normalize(Vec2::new(f32::NAN, 1.0), dz);
        assert_eq!(nan_vec, Vec2::ZERO);
    }

    #[test]
    fn action_buffer_integer_tick_window_consumption() {
        let jump = ActionId::from_name("jump");
        let mut buf = ActionBuffer::new();
        buf.record_press(jump, 100);

        // Within 6-tick buffer window -> buffered and consumable once.
        assert!(buf.is_buffered(jump, 104, 6));
        assert!(buf.consume(jump, 106, 6));
        // Second consume on same tick must return false.
        assert!(!buf.consume(jump, 106, 6));

        // Expired outside window -> returns false and prunes entry.
        buf.record_press(jump, 200);
        assert!(!buf.is_buffered(jump, 207, 6));
        assert!(!buf.consume(jump, 207, 6));
        assert!(buf.is_empty());
    }

    #[test]
    fn pending_input_queue_prevents_dropped_taps_and_double_edges() {
        let jump = ActionId::from_name("jump");
        let ctx_id = InputContextId(1);
        let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
        ctx.add_binding(ActionBinding::key(jump, KeyCode::Space));

        let mut map = ActionMap::new();
        map.insert_context(ctx);
        let mut stack = InputContextStack::new();
        stack.push(ctx_id);

        let mut queue = PendingInputQueue::new();

        // Case 1: Fast tap (press + release within one render frame) is NOT dropped on tick 0.
        queue.push(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        queue.push(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        });
        let snap0 = queue.consume_for_tick(0, true, &map, &mut stack);
        assert!(snap0.just_pressed(jump));
        assert!(snap0.just_released(jump));
        assert!(!snap0.is_pressed(jump));
        assert_eq!(queue.pending_queue_len(), 0);

        // Case 2: Slow render frame with 3 catch-up FixedUpdate ticks -> edge fires ONLY on first tick.
        queue.push(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        let t1 = queue.consume_for_tick(1, true, &map, &mut stack);
        let t2 = queue.consume_for_tick(2, false, &map, &mut stack);
        let t3 = queue.consume_for_tick(3, false, &map, &mut stack);
        assert!(t1.just_pressed(jump) && t1.is_pressed(jump));
        assert!(!t2.just_pressed(jump) && t2.is_pressed(jump));
        assert!(!t3.just_pressed(jump) && t3.is_pressed(jump));
    }

    #[test]
    fn context_stack_priority_and_swallowed_until_released() {
        let confirm = ActionId::from_name("ui_confirm");
        let attack = ActionId::from_name("gameplay_attack");

        let gameplay_id = InputContextId(1);
        let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
        gameplay.add_binding(ActionBinding::key(attack, KeyCode::Space));

        let modal_id = InputContextId(2);
        let mut modal = InputContext::new(modal_id, "modal_ui", 100, true);
        modal.add_binding(ActionBinding::key(confirm, KeyCode::Space));

        let mut map = ActionMap::new();
        map.insert_context(gameplay);
        map.insert_context(modal);

        let mut stack = InputContextStack::new();
        stack.push(gameplay_id);
        stack.push(modal_id);

        let mut queue = PendingInputQueue::new();
        queue.push(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });

        // Tick 0: modal blocks gameplay; Space triggers ui_confirm.
        let s0 = queue.consume_for_tick(0, true, &map, &mut stack);
        assert!(s0.just_pressed(confirm));
        assert!(!s0.is_pressed(attack));

        // Modal closes on Space press and swallows Space until released.
        stack.pop();
        stack.swallow_until_released(DigitalBinding::Key(KeyCode::Space));

        // Tick 1: Space is still physically held, must NOT leak into gameplay_attack.
        let s1 = queue.consume_for_tick(1, true, &map, &mut stack);
        assert!(!s1.is_pressed(attack));
        assert!(!s1.just_pressed(attack));

        // Tick 2: Space released -> clears swallow lock.
        queue.push(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        });
        let _ = queue.consume_for_tick(2, true, &map, &mut stack);
        assert!(!stack.is_swallowed(DigitalBinding::Key(KeyCode::Space)));

        // Tick 3: fresh press now reaches gameplay_attack cleanly.
        queue.push(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        let s3 = queue.consume_for_tick(3, true, &map, &mut stack);
        assert!(s3.just_pressed(attack));
    }

    #[test]
    fn differential_binding_patch_roundtrip() {
        let jump = ActionId::from_name("jump");
        let ctx_id = InputContextId(1);
        let mut base_ctx = InputContext::new(ctx_id, "gameplay", 0, false);
        base_ctx.add_binding(ActionBinding::key(jump, KeyCode::Space));

        let mut base = ActionMap::new();
        base.insert_context(base_ctx);

        let mut customized = base.clone();
        if let Some(ctx) = customized.context_mut(ctx_id) {
            ctx.bindings[0].source = BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyK));
        }

        let patch = customized.diff_against(&base);
        assert_eq!(patch.overrides.len(), 1);

        let serialized = patch.to_text();
        let parsed = BindingPatch::from_text(&serialized);
        assert_eq!(parsed, Ok(patch.clone()));

        let mut reconstructed = base.clone();
        reconstructed.apply_patch(&patch);
        assert_eq!(reconstructed, customized);
    }

    #[test]
    fn null_gamepad_backend_and_optional_gilrs_filter_contract() {
        let mut backend = NullGamepadBackend::new();
        assert_eq!(backend.backend_name(), "null");
        assert!(backend.default_filters_disabled());

        backend.inject_event(RawInputEvent::GamepadButton {
            id: GamepadId(0),
            button: GamepadButton::South,
            pressed: true,
        });
        let mut drained = Vec::new();
        assert_eq!(backend.poll_events(&mut drained), 1);
        assert_eq!(drained.len(), 1);
        // Drained completely.
        assert_eq!(backend.poll_events(&mut drained), 0);

        let handle = backend.play_rumble(GamepadId(0), RumbleSpec::new(0.8, 0.4, 250));
        assert!(handle.is_ok());
        assert_eq!(backend.active_rumble_count(), 1);
        if let Ok(h) = handle {
            backend.stop_rumble(h);
        }
        assert_eq!(backend.active_rumble_count(), 0);

        #[cfg(feature = "gamepad")]
        {
            const { assert!(!GilrsBackend::WITH_DEFAULT_FILTERS) };
            let fallback = GilrsBackend::try_new_or_null();
            assert!(fallback.default_filters_disabled());
        }
    }
}
