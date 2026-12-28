pub mod accessibility;
pub mod action_map;
pub mod adaptive_trigger_resistance_curve;
pub mod aim_assist_magnetism_filter;
pub mod analog_deadzone_calibrator;
pub mod camera_orbit_damping_filter;
pub mod chord_macro_sequence_recognizer;
pub mod chord_sequence_matcher;
pub mod combo;
pub mod conflict_matrix;
pub mod device;
pub mod error;
pub mod frame_injector;
pub mod gamepad;
pub mod gesture_radial_swipe_classifier;
pub mod gesture_recognizer;
pub mod haptics;
pub mod haptics_scheduler;
pub mod hold_charge_release_tracker;
pub mod input_buffer;
pub mod input_double_tap_dash_window_detector;
pub mod input_repeat_debounce_filter;
pub mod input_trigger_deadzone_hysteresis_gate;
pub mod macro_injector;
pub mod motion_input;
pub mod player_router;
pub mod queue;
pub mod radial_stick_flick_detector;
pub mod remap_profile;
pub mod remapping_solver;
pub mod replay;
pub mod replay_codec;
pub mod replay_mod_fingerprint;
mod time_machine_codec;
pub mod types;
pub mod virtual_cursor_snap;

pub use accessibility::{
    DeadzonePreset, DeadzoneShape, HoldToToggleRule, InputAccessibilityLayer, ResponseCurve,
    StickResponseConfig, ToggleFocusPolicy,
};
pub use action_map::{
    ActionBinding, ActionKind, ActionMap, ActionRebindProfile, BindingConflict, BindingOverride,
    BindingPatch, BindingSource, DigitalBinding, InputContext, InputContextId, InputContextStack,
    PhysicalInput,
};
pub use adaptive_trigger_resistance_curve::{
    ADAPTIVE_TRIGGER_RESISTANCE_CURVE_HASH_DOMAIN, AdaptiveTriggerError,
    AdaptiveTriggerResistanceCurve, ResistanceControlPoint, TRIGGER_BPS_SCALE, TriggerChannelKey,
    TriggerFeedbackCommand, TriggerProfile, TriggerSide,
};
pub use aim_assist_magnetism_filter::{
    AIM_ASSIST_BPS_SCALE, AIM_ASSIST_MAGNETISM_FILTER_HASH_DOMAIN,
    AIM_ASSIST_MAGNETISM_TIME_BASE_MS, AIM_ASSIST_STICK_MAX, AIM_ASSIST_STICK_MIN, AimAssistConfig,
    AimAssistMagnetismFilter, AimAssistOutput, AimTargetCandidate,
};
pub use analog_deadzone_calibrator::{
    ANALOG_DEADZONE_CALIBRATOR_HASH_DOMAIN, AnalogDeadzoneCalibrator, BPS_SCALE,
    CalibratedStickOutput, DEFAULT_AXIS_FULL_SCALE, DEFAULT_DRIFT_MIN_SAMPLES,
    DEFAULT_DRIFT_STATIONARY_THRESHOLD, DeadzoneShape as CalibratorDeadzoneShape, DriftWindow,
    MAX_CALIBRATED_STICKS, MAX_CURVE_KNOTS, MAX_DRIFT_SAMPLES,
    ResponseCurve as CalibratorResponseCurve, StickCalibrationError, StickCalibrationProfile,
    isqrt_u64,
};
pub use camera_orbit_damping_filter::{
    CAMERA_ORBIT_BPS_SCALE, CAMERA_ORBIT_DAMPING_FILTER_HASH_DOMAIN, CAMERA_ORBIT_FULL_TURN_MDEG,
    CAMERA_ORBIT_INPUT_MAX_BPS, CAMERA_ORBIT_INPUT_MIN_BPS, CAMERA_ORBIT_MAX_PITCH_LIMIT_MDEG,
    CAMERA_ORBIT_MIN_PITCH_LIMIT_MDEG, CameraOrbitConfig, CameraOrbitDampingFilter,
    CameraOrbitError, CameraOrbitSample,
};
pub use chord_macro_sequence_recognizer::{
    BufferedMacroFrame, CHORD_MACRO_SEQUENCE_RECOGNIZER_HASH_DOMAIN, ChordMacroDefinition,
    ChordMacroError, ChordMacroId, ChordMacroMatch, ChordMacroProgress,
    ChordMacroSequenceRecognizer, ChordMacroStep, DEFAULT_MACRO_RING_CAPACITY,
    MAX_MACRO_RING_CAPACITY, MAX_MACRO_STEPS, MacroConsumePolicy, MacroInputFrame,
};
pub use chord_sequence_matcher::{
    CHORD_SEQUENCE_MATCHER_HASH_DOMAIN, ChordBinding, ChordEvent, ChordId, ChordKey,
    ChordMatcherError, ChordSequenceMatcher, ChordState, RepeatCadence,
};
pub use combo::{
    ChordComboRecognizer, ChordDefinition, ChordMatch, ComboId, ComboMatch, ComboMatcherRule,
    ComboProgress, ComboRecognizer, ComboRule, ComboSequence, ComboSequenceMatch,
    ComboSequenceMatcher, ComboStep, DEFAULT_COMBO_HISTORY_CAPACITY,
    DEFAULT_INPUT_BUFFER_WINDOW_TICKS, InputDispatchResult,
};
pub use conflict_matrix::{
    BindingConflictEntry, BindingConflictMatrix, BindingRelationKind, ContextBindingRef,
    analyze_all_context_conflicts, analyze_binding_conflicts,
};
pub use device::{
    ActiveDeviceChangedEvent, ActiveInputDevice, DeviceSwitchConfig, GamepadFamily, GamepadInfo,
    GamepadLifecycleEvent, InputDeviceTracker, PromptGlyphStyle,
};
pub use error::InputError;
pub use frame_injector::{
    InputFrameInjector, InputInjectorSnapshot, InputSnapshotTimeline, InputTimelineEntry,
    SyntheticInputFrame,
};
#[cfg(feature = "gamepad")]
pub use gamepad::GilrsBackend;
pub use gamepad::{GamepadBackend, NullGamepadBackend, RumbleHandle, RumbleSpec};
pub use gesture_radial_swipe_classifier::{
    GESTURE_RADIAL_SWIPE_CLASSIFIER_HASH_DOMAIN, GestureRadialSwipeClassifier, RadialSectorLayout,
    RadialSwipeCancelReason, RadialSwipeConfig, RadialSwipeError, RadialSwipeEvent,
    RadialSwipePhase, RadialSwipeSample, RadialSwipeSector, SWIPE_PERMILLE_SCALE, SwipeChannelId,
    classify_radial_sector, isqrt_u128,
};
pub use gesture_recognizer::{
    DEFAULT_CHORD_WINDOW_TICKS, DEFAULT_DOUBLE_TAP_WINDOW_TICKS, DEFAULT_FLICK_COOLDOWN_TICKS,
    DEFAULT_FLICK_DEADZONE, DEFAULT_FLICK_MIN_MAGNITUDE, DEFAULT_FLICK_MIN_SPEED_PER_TICK,
    DEFAULT_FLICK_WINDOW_TICKS, DEFAULT_HOLD_DURATION_TICKS, DEFAULT_TAP_MAX_TICKS,
    DEFAULT_WINDOW_SCALE_PERMILLE, DIGITAL_GESTURE_ARBITRATION_ORDER, FlickDirection,
    FlickDirectionFilter, GestureCancelReason, GestureError, GestureEvent, GestureId, GestureKind,
    GesturePhase, GestureRecognizer, GestureRule, GestureSpec, MAX_WINDOW_SCALE_PERMILLE,
    MIN_WINDOW_SCALE_PERMILLE, hash_event_batch, is_valid_player_slot, scale_window_ticks,
};
pub use haptics::{
    DEFAULT_MAX_ACTIVE_HAPTIC_EFFECTS, HAPTIC_TRACE_MAGIC, HAPTIC_TRACE_VERSION, HapticCommand,
    HapticController, HapticTarget, HapticTrace, HapticTraceEntry, HapticTraceEvent,
    RumbleEnvelope, RumbleMotorLevel,
};
pub use haptics_scheduler::{
    AdsrEnvelope, DEFAULT_DUCKING_GAIN, DEFAULT_DUCKING_PRIORITY_THRESHOLD,
    DEFAULT_MAX_EVENTS_PER_SLOT, DEFAULT_PAUSE_TIMEOUT_TICKS, HapticChannel,
    HapticDisconnectPolicy, HapticEventId, HapticEventRequest, HapticMixMode,
    HapticSchedulerConfig, HapticSchedulerEvent, HapticWaveform, HapticWaveformScheduler,
    HotplugReassignPolicy, KeyframeWaveform, PriorityDuckingConfig, SlotBindingState,
    SlotHapticLimiter, WaveformKeyframe,
};
pub use hold_charge_release_tracker::{
    ChargeActionId, ChargeActionSpec, ChargeEvent, ChargeSpecError, ChargeState,
    HOLD_CHARGE_RELEASE_TRACKER_HASH_DOMAIN, HoldChargeReleaseTracker, OverchargePolicy,
    PerfectWindow,
};
pub use input_buffer::{
    BufferedInput, DEFAULT_INPUT_BUFFER_CAPACITY, DEFAULT_INPUT_BUFFER_WINDOW, InputBuffer,
};
pub use input_double_tap_dash_window_detector::{
    DOUBLE_TAP_DASH_BPS_SCALE, DashChannelExpiryEvent, DashChannelStepOutput, DashDetectorPhase,
    DashDirectionBps, DashPlayerChannelId, DashPlayerChannelState, DashRejectionReason,
    DashTriggerEvent, DoubleTapDashConfig, DoubleTapDashError,
    INPUT_DOUBLE_TAP_DASH_WINDOW_DETECTOR_HASH_DOMAIN, InputDoubleTapDashWindowDetector,
    direction_alignment_satisfied,
};
pub use input_repeat_debounce_filter::{
    DebounceRepeatConfig, DigitalKeyId, INPUT_REPEAT_DEBOUNCE_FILTER_HASH_DOMAIN,
    InputRepeatDebounceFilter, KeyStepEvent, SocdAxisId, SocdPairDef, SocdPolicy,
};
pub use input_trigger_deadzone_hysteresis_gate::{
    INPUT_TRIGGER_DEADZONE_HYSTERESIS_GATE_HASH_DOMAIN, InputTriggerDeadzoneHysteresisGate,
    TRIGGER_GATE_BPS_SCALE, TriggerChannelState, TriggerChannelUpdate, TriggerGateChannelId,
    TriggerGateConfig, TriggerGateError, TriggerGateEvent, TriggerGateEventKind, TriggerPullStage,
};
pub use macro_injector::{InputMacroStep, InputScriptPlayer, sanitize_raw_input_event};
pub use motion_input::{
    DEFAULT_ANALOG_DIRECTION_THRESHOLD, DEFAULT_MOTION_HISTORY_CAPACITY, DirectionHistoryEntry,
    FourWayInput, MotionActionEvent, MotionDefinition, MotionId, MotionInputRecognizer,
    MotionMatch, MotionStep, MotionTriggerKind, NumpadDirection, SocdCleaner, SocdMode,
};
pub use player_router::{
    DeviceAssignment, DisconnectPolicy, JoinOnPressPolicy, KeyboardZone, MAX_PLAYER_SLOTS,
    MIN_PLAYER_SLOTS, PlayerInputRouter, PlayerRouterConfig, PlayerRouterError, PlayerRouterEvent,
    PlayerSlot, PlayerSlotInfo, SlotConnectionState,
};
pub use queue::{
    ActionBuffer, InputSource, LiveInputSource, PendingInputQueue, RawInputEvent,
    ScriptedInputSource, TickDeviceObservation,
};
pub use radial_stick_flick_detector::{
    OctantDirection, RADIAL_STICK_FLICK_DETECTOR_HASH_DOMAIN, RadialStickFlickDetector,
    StickChannelId, StickFlickConfig, StickFlickError, StickFlickEvent, StickSample,
};
pub use remap_profile::{REMAP_PROFILE_SCHEMA_VERSION, RemapProfile};
pub use remapping_solver::{
    ArbitratedBinding, ConflictResolutionSuggestion, ConflictSeverity, ConflictSolverReport,
    ContextArbitrationResult, ContextStackArbiter, ContextStackEntry, DEFAULT_REMAP_AUDIT_CAPACITY,
    InputConflictSolver, InputRemappingSolver, RebindOutcome, RebindSimulationReport,
    RemapAuditAction, RemapAuditEntry, RemapConflictDiagnostic, RemapConflictKind,
    RemapConflictPolicy, RemapRequest, ShadowReason, ShadowedBinding,
};
pub use replay::{
    DEFAULT_INPUT_WINDOW_PRE_TICKS, DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS,
    DivergenceBracket, ExactTickDivergence, REPLAY_FORMAT_VERSION, REPLAY_FORMAT_VERSION_V1,
    REPLAY_FORMAT_VERSION_V2, REPLAY_FORMAT_VERSION_V3, REPLAY_MAGIC, ReplayCheckpoint,
    ReplayDeltaFrame, ReplayDivergenceTracker, ReplayFile, ReplayHeader, ReplayInputWindowEntry,
    ReplayPlayer, ReplayRecorder, ReplayStats, ReplayTailExport, ReplayTailWindow,
    bisect_divergent_tick, fold_blake3_to_u64, locate_divergence_bracket,
};
pub use replay_codec::{
    INPUT_STREAM_MAGIC, INPUT_STREAM_VERSION, InputReplayCodec, InputStreamHeader,
    MAX_INPUT_STREAM_EVENTS, TickInputEvent,
};
pub use replay_mod_fingerprint::{
    REPLAY_DIGEST_HEX_LEN, REPLAY_MAX_ACTIVE_MODS, REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION,
    REPLAY_MOD_ID_MAX_LEN, REPLAY_MOD_ID_MIN_LEN, REPLAY_MOD_VERSION_MAX_LEN,
    ReplayModEntryFingerprint, ReplayModMismatchKind, ReplayModMismatchPolicy,
    ReplayModMismatchReport, ReplayModStackFingerprint, check_replay_mod_compatibility,
    compare_replay_mod_fingerprints, format_digest_hex_32, format_digest_hex_32_buf,
    format_digest_hex_32_into, parse_digest_hex_32, validate_replay_mod_id,
    validate_replay_mod_version,
};
pub use types::{
    ActionId, ActionSnapshot, ActionValue, AnalogDeadzoneConfig, DeadzoneConfig, DigitalState,
    GamepadAxis, GamepadButton, GamepadId, InputSourceKind, KeyCode, MouseButton,
    apply_axis1d_deadzone, apply_radial_deadzone_and_normalize, canonical_f32,
};
pub use virtual_cursor_snap::{
    CardinalDir, CursorInputSample, DEFAULT_DPAD_CONE_HALF_ANGLE_DEG, DEFAULT_INNER_DEADZONE,
    DEFAULT_MAGNET_PULL_STRENGTH, DEFAULT_MAX_SPEED_PX_PER_SEC, DEFAULT_OUTER_DEADZONE,
    DEFAULT_RESPONSE_EXPONENT, DEFAULT_SNAP_RADIUS_PX, DEFAULT_SNAP_SLOWDOWN_FACTOR,
    DEFAULT_VIEWPORT_HEIGHT, DEFAULT_VIEWPORT_WIDTH, SnapTargetId, SnapTargetRect,
    VIRTUAL_CURSOR_SNAP_HASH_DOMAIN, VirtualCursorConfig, VirtualCursorFrameOutput,
    VirtualCursorSnapRouter, evaluate_radial_stick_response,
};

use unbound_engine_core::{
    Blake3Hasher, DeterministicHasher, EngineApp, HashLayer, PieParticipant, Plugin, Stage,
    TimeMachineError, TimeMachineParticipant,
};

pub const INPUT_SYSTEM_ORDER: i32 = -1000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InputSubsystem;

#[derive(Debug, Clone)]
pub struct InputRuntimeSnapshot {
    tick: u64,
    action_map: ActionMap,
    context_stack: InputContextStack,
    queue: PendingInputQueue,
    buffer: ActionBuffer,
    chord_combo: ChordComboRecognizer,
    accessibility: InputAccessibilityLayer,
    device_tracker: InputDeviceTracker,
    haptics: HapticController,
    current_snapshot: ActionSnapshot,
    runtime_hash: u64,
    layer_hash: [u8; 32],
}

impl InputRuntimeSnapshot {
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    #[must_use]
    pub const fn runtime_hash(&self) -> u64 {
        self.runtime_hash
    }

    #[must_use]
    pub const fn input_layer_hash(&self) -> [u8; 32] {
        self.layer_hash
    }

    #[must_use]
    pub const fn action_snapshot(&self) -> &ActionSnapshot {
        &self.current_snapshot
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_u64(self.runtime_hash);
        hasher.write_bytes(&self.layer_hash);
    }
}

#[derive(Debug, Clone)]
struct InputPieSnapshot {
    action_map: ActionMap,
    active_context_ids: Vec<InputContextId>,
    active_source: InputSourceKind,
    chord_combo: ChordComboRecognizer,
    accessibility: InputAccessibilityLayer,
    device_tracker: InputDeviceTracker,
    haptics: HapticController,
}

#[derive(Debug, Clone, Default)]
pub struct InputRuntime {
    pub action_map: ActionMap,
    pub context_stack: InputContextStack,
    pub queue: PendingInputQueue,
    pub buffer: ActionBuffer,
    pub chord_combo: ChordComboRecognizer,
    pub accessibility: InputAccessibilityLayer,
    pub device_tracker: InputDeviceTracker,
    pub haptics: HapticController,
    pub current_snapshot: ActionSnapshot,
    pie_snapshot: Option<InputPieSnapshot>,
    scratch_gamepad_events: Vec<RawInputEvent>,
    scratch_connected_gamepads: Vec<GamepadId>,
}

impl InputRuntime {
    #[must_use]
    pub fn new(action_map: ActionMap, context_stack: InputContextStack) -> Self {
        Self {
            action_map,
            context_stack,
            queue: PendingInputQueue::new(),
            buffer: ActionBuffer::new(),
            chord_combo: ChordComboRecognizer::new(),
            accessibility: InputAccessibilityLayer::new(),
            device_tracker: InputDeviceTracker::new(),
            haptics: HapticController::new(),
            current_snapshot: ActionSnapshot::default(),
            pie_snapshot: None,
            scratch_gamepad_events: Vec::new(),
            scratch_connected_gamepads: Vec::new(),
        }
    }

    pub fn push_raw(&mut self, event: RawInputEvent) {
        self.queue.push(event);
    }

    pub fn on_focus_lost(&mut self) {
        self.queue.push_focus_lost();
    }

    pub fn on_focus_gained(&mut self) {
        self.queue.push_focus_gained();
    }

    pub fn poll_gamepad_backend(&mut self, backend: &mut dyn GamepadBackend) -> usize {
        backend.visit_connected_gamepads(&mut |info| {
            self.device_tracker.sync_gamepad_info(info);
        });
        self.scratch_gamepad_events.clear();
        let count = backend.poll_events(&mut self.scratch_gamepad_events);
        for &ev in &self.scratch_gamepad_events {
            if let RawInputEvent::GamepadConnected { id } = ev {
                backend.visit_gamepad_info(id, &mut |info| {
                    self.device_tracker.sync_gamepad_info(info);
                });
            }
        }
        self.queue
            .extend(self.scratch_gamepad_events.iter().copied());
        self.scratch_gamepad_events.clear();
        count
    }

    #[must_use]
    pub const fn active_device(&self) -> ActiveInputDevice {
        self.device_tracker.active_device()
    }

    #[must_use]
    pub const fn prompt_glyph_style(&self) -> PromptGlyphStyle {
        self.device_tracker.prompt_glyph_style()
    }

    pub fn submit_haptic(&mut self, tick: u64, command: HapticCommand) {
        self.haptics.submit(tick, command);
    }

    pub fn flush_haptics_to_backend(
        &mut self,
        backend: &mut dyn GamepadBackend,
        step_duration_ms: u32,
    ) {
        self.haptics.flush_to_backend(backend, step_duration_ms);
    }

    pub fn step_fixed_tick(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
    ) -> &ActionSnapshot {
        self.device_tracker.begin_tick();
        self.queue.consume_for_tick_into(
            tick,
            is_first_fixed_tick_in_frame,
            &self.action_map,
            &mut self.context_stack,
            &mut self.current_snapshot,
        );
        for &obs in self.queue.last_tick_observations() {
            match obs {
                TickDeviceObservation::KeyboardOrMouseDiscrete => {
                    self.device_tracker.observe_keyboard_or_mouse_discrete(tick);
                }
                TickDeviceObservation::MouseDelta(delta) => {
                    self.device_tracker.observe_mouse_delta(tick, delta);
                }
                TickDeviceObservation::GamepadConnected(id) => {
                    self.device_tracker.on_gamepad_connected(tick, id);
                }
                TickDeviceObservation::GamepadDisconnected {
                    id,
                    cleared_buttons,
                    cleared_axes,
                } => {
                    self.device_tracker.on_gamepad_disconnected(
                        tick,
                        id,
                        cleared_buttons,
                        cleared_axes,
                    );
                    self.haptics.on_gamepad_disconnected(tick, id);
                }
                TickDeviceObservation::GamepadButton(id) => {
                    self.device_tracker.observe_gamepad_button(tick, id);
                }
                TickDeviceObservation::GamepadAxis { id, value } => {
                    self.device_tracker.observe_gamepad_axis(tick, id, value);
                }
            }
        }
        if !self.haptics.is_pristine() {
            self.device_tracker
                .connected_gamepad_ids_into(&mut self.scratch_connected_gamepads);
            let _ = self.haptics.step_tick(
                tick,
                self.device_tracker.active_device(),
                &self.scratch_connected_gamepads,
            );
        }
        if !self.accessibility.is_pristine() {
            let focus_lost = self.queue.last_tick_lost_focus();
            self.accessibility
                .apply_snapshot(&mut self.current_snapshot, focus_lost);
        }
        self.buffer.record_snapshot(&self.current_snapshot);
        &self.current_snapshot
    }

    pub fn step_fixed_tick_with_dispatch(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
    ) -> InputDispatchResult {
        let mut out = InputDispatchResult::default();
        self.step_fixed_tick_with_dispatch_into(tick, is_first_fixed_tick_in_frame, &mut out);
        out
    }

    pub fn step_fixed_tick_with_dispatch_into(
        &mut self,
        tick: u64,
        is_first_fixed_tick_in_frame: bool,
        out: &mut InputDispatchResult,
    ) {
        let _ = self.step_fixed_tick(tick, is_first_fixed_tick_in_frame);
        self.chord_combo
            .feed_snapshot_into(&self.current_snapshot, out);
    }

    pub fn reset_pie_state(&mut self) {
        self.queue.reset_pie_state();
        self.buffer.clear();
        self.chord_combo.reset_for_pie();
        self.accessibility.reset_for_pie();
        self.device_tracker.reset_for_pie();
        self.haptics.reset_for_pie();
        self.context_stack.clear_swallowed();
        self.current_snapshot = ActionSnapshot::default();
        if let Some(ref snapshot) = self.pie_snapshot {
            self.context_stack
                .replace_active_ids(&snapshot.active_context_ids);
        }
    }

    #[must_use]
    pub fn pending_queue_len(&self) -> usize {
        self.queue.pending_queue_len()
    }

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
        if !self.device_tracker.is_pristine() {
            hasher.write_u64(self.device_tracker.state_hash_u64());
        }
        if !self.haptics.is_pristine() {
            hasher.write_u64(self.haptics.state_hash_u64());
        }
        hasher.finish()
    }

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
        if !self.device_tracker.is_pristine() {
            self.device_tracker.write_blake3(&mut hasher);
        }
        if !self.haptics.is_pristine() {
            self.haptics.write_blake3(&mut hasher);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn export_state_hash(&self) -> [u8; 32] {
        self.input_layer_hash()
    }

    pub fn encode_snapshot_blob_into(&self, out: &mut Vec<u8>) {
        time_machine_codec::encode_input_runtime_into(self, out);
    }

    #[must_use]
    pub fn capture_snapshot(&self, tick: u64) -> InputRuntimeSnapshot {
        InputRuntimeSnapshot {
            tick,
            action_map: self.action_map.clone(),
            context_stack: self.context_stack.clone(),
            queue: self.queue.clone(),
            buffer: self.buffer.clone(),
            chord_combo: self.chord_combo.clone(),
            accessibility: self.accessibility.clone(),
            device_tracker: self.device_tracker.clone(),
            haptics: self.haptics.clone(),
            current_snapshot: self.current_snapshot.clone(),
            runtime_hash: self.runtime_hash(),
            layer_hash: self.input_layer_hash(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &InputRuntimeSnapshot) {
        self.action_map = snapshot.action_map.clone();
        self.context_stack = snapshot.context_stack.clone();
        self.queue = snapshot.queue.clone();
        self.buffer = snapshot.buffer.clone();
        self.chord_combo = snapshot.chord_combo.clone();
        self.accessibility = snapshot.accessibility.clone();
        self.device_tracker = snapshot.device_tracker.clone();
        self.haptics = snapshot.haptics.clone();
        self.current_snapshot = snapshot.current_snapshot.clone();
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
            device_tracker: self.device_tracker.clone(),
            haptics: self.haptics.clone(),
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
            self.device_tracker = snapshot.device_tracker;
            self.haptics = snapshot.haptics;
            self.haptics.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.input_layer_hash()
    }
}

impl TimeMachineParticipant for InputRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Input
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        time_machine_codec::encode_input_runtime(self)
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        time_machine_codec::decode_input_runtime(self, bytes).map_err(|detail| {
            TimeMachineError::ParticipantDecodeFailed {
                participant_name: String::from("input"),
                detail,
            }
        })
    }
}

#[derive(Debug, Default)]
pub struct InputPlugin {
    initial_runtime: Option<InputRuntime>,
}

impl InputPlugin {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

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

        let inside = apply_radial_deadzone_and_normalize(Vec2::new(0.1, 0.1), dz);
        assert_eq!(inside, Vec2::ZERO);

        let diag = apply_radial_deadzone_and_normalize(Vec2::new(1.0, 1.0), DeadzoneConfig::none());
        assert!((diag.length() - 1.0).abs() < 1e-5);
        assert!((diag.x - diag.y).abs() < 1e-5);

        let mid = apply_radial_deadzone_and_normalize(Vec2::new(0.55, 0.0), dz);
        assert!((mid.x - 0.5).abs() < 1e-5);
        assert_eq!(mid.y, 0.0);

        let nan_vec = apply_radial_deadzone_and_normalize(Vec2::new(f32::NAN, 1.0), dz);
        assert_eq!(nan_vec, Vec2::ZERO);
    }

    #[test]
    fn action_buffer_integer_tick_window_consumption() {
        let jump = ActionId::from_name("jump");
        let mut buf = ActionBuffer::new();
        buf.record_press(jump, 100);

        assert!(buf.is_buffered(jump, 104, 6));
        assert!(buf.consume(jump, 106, 6));
        assert!(!buf.consume(jump, 106, 6));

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

        let s0 = queue.consume_for_tick(0, true, &map, &mut stack);
        assert!(s0.just_pressed(confirm));
        assert!(!s0.is_pressed(attack));

        stack.pop();
        stack.swallow_until_released(DigitalBinding::Key(KeyCode::Space));

        let s1 = queue.consume_for_tick(1, true, &map, &mut stack);
        assert!(!s1.is_pressed(attack));
        assert!(!s1.just_pressed(attack));

        queue.push(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        });
        let _ = queue.consume_for_tick(2, true, &map, &mut stack);
        assert!(!stack.is_swallowed(DigitalBinding::Key(KeyCode::Space)));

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
