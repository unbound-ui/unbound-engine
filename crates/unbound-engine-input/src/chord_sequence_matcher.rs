use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant};

use crate::types::{GamepadButton, KeyCode, MouseButton};

/// Domain separation prefix for [`ChordSequenceMatcher::state_hash`].
pub const CHORD_SEQUENCE_MATCHER_HASH_DOMAIN: &str = "unbound.input.chord_sequence_matcher.v1";

/// Stable deterministic identifier for a registered chord binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ChordId(pub u64);

impl ChordId {
    /// Derives a deterministic identifier from a human-readable chord name.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(CHORD_SEQUENCE_MATCHER_HASH_DOMAIN.as_bytes());
        hasher.write_bytes(b":id:");
        hasher.write_bytes(name.as_bytes());
        Self(hasher.finish())
    }
}

/// Digital input key participating in a simultaneous chord binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChordKey {
    Key(KeyCode),
    Mouse(MouseButton),
    Gamepad(GamepadButton),
    Custom(u32),
}

impl From<KeyCode> for ChordKey {
    fn from(code: KeyCode) -> Self {
        Self::Key(code)
    }
}

impl From<MouseButton> for ChordKey {
    fn from(button: MouseButton) -> Self {
        Self::Mouse(button)
    }
}

impl From<GamepadButton> for ChordKey {
    fn from(button: GamepadButton) -> Self {
        Self::Gamepad(button)
    }
}

impl ChordKey {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Key(code) => {
                hasher.write_u32(1);
                hasher.write_u32(code as u32);
            }
            Self::Mouse(button) => {
                hasher.write_u32(2);
                hasher.write_u32(button as u32);
            }
            Self::Gamepad(button) => {
                hasher.write_u32(3);
                hasher.write_u32(button as u32);
            }
            Self::Custom(code) => {
                hasher.write_u32(4);
                hasher.write_u32(code);
            }
        }
    }
}

/// Error returned when registering or validating an invalid chord binding or cadence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChordMatcherError {
    /// Chord binding contained no keys.
    EmptyKeySet { id: ChordId },
    /// Hold-to-repeat cadence specified a zero repeat interval.
    ZeroRepeatInterval { id: ChordId },
}

impl fmt::Display for ChordMatcherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKeySet { id } => {
                write!(f, "chord binding {:?} must contain at least one key", id)
            }
            Self::ZeroRepeatInterval { id } => {
                write!(
                    f,
                    "chord binding {:?} repeat_interval_ticks must be greater than 0",
                    id
                )
            }
        }
    }
}

impl std::error::Error for ChordMatcherError {}

/// Integer-tick hold-to-repeat cadence configuration.
///
/// Using pure integer ticks avoids floating-point accumulation drift across long holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepeatCadence {
    /// Delay in ticks after initial trigger before the first [`ChordEvent::Repeated`] fires.
    ///
    /// When `0`, the first repeat fires after `repeat_interval_ticks` ticks so a single tick
    /// never emits both `Triggered` and `Repeated`.
    pub initial_delay_ticks: u64,
    /// Interval in ticks between consecutive [`ChordEvent::Repeated`] events.
    ///
    /// A value of `0` is treated as disabled during runtime evaluation to guarantee zero panics.
    pub repeat_interval_ticks: u64,
}

impl RepeatCadence {
    /// Creates a validated hold-to-repeat cadence.
    pub const fn new(initial_delay_ticks: u64, repeat_interval_ticks: u64) -> Self {
        Self {
            initial_delay_ticks,
            repeat_interval_ticks,
        }
    }

    /// Creates a disabled cadence (`repeat_interval_ticks == 0`).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            initial_delay_ticks: 0,
            repeat_interval_ticks: 0,
        }
    }

    /// Returns `true` if this cadence will emit periodic repeat events.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.repeat_interval_ticks > 0
    }

    fn first_repeat_tick(self, triggered_tick: u64) -> Option<u64> {
        if self.repeat_interval_ticks == 0 {
            return None;
        }
        let delta = if self.initial_delay_ticks > 0 {
            self.initial_delay_ticks
        } else {
            self.repeat_interval_ticks
        };
        triggered_tick.checked_add(delta)
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.initial_delay_ticks);
        hasher.write_u64(self.repeat_interval_ticks);
    }
}

/// Declarative binding for a simultaneous multi-key chord with optional hold-to-repeat cadence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChordBinding {
    pub id: ChordId,
    pub keys: BTreeSet<ChordKey>,
    /// Maximum allowed tick spread between earliest and latest key press in `keys`.
    ///
    /// `0` requires all keys in the chord to be pressed on the exact same tick.
    pub sync_window_ticks: u64,
    /// Arbitration priority (higher value wins; ties break by ascending [`ChordId`]).
    pub priority: i32,
    /// When `true`, an active chord suppresses lower-priority chords sharing any of its keys.
    pub suppress_sub_keys: bool,
    /// Optional hold-to-repeat cadence while all keys in the chord remain held.
    pub repeat: Option<RepeatCadence>,
}

impl ChordBinding {
    /// Constructs a new chord binding from an iterator of keys.
    #[must_use]
    pub fn new<I>(id: ChordId, keys: I, sync_window_ticks: u64) -> Self
    where
        I: IntoIterator<Item = ChordKey>,
    {
        Self {
            id,
            keys: keys.into_iter().collect(),
            sync_window_ticks,
            priority: 0,
            suppress_sub_keys: true,
            repeat: None,
        }
    }

    /// Sets the arbitration priority (higher value wins).
    #[must_use]
    pub const fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// Sets whether activating this chord suppresses lower-priority bindings on overlapping keys.
    #[must_use]
    pub const fn with_suppress_sub_keys(mut self, suppress: bool) -> Self {
        self.suppress_sub_keys = suppress;
        self
    }

    /// Attaches a hold-to-repeat cadence to this chord binding.
    #[must_use]
    pub const fn with_repeat(mut self, repeat: RepeatCadence) -> Self {
        self.repeat = Some(repeat);
        self
    }

    /// Validates binding invariants (non-empty key set and positive repeat interval if configured).
    pub fn validate(&self) -> Result<(), ChordMatcherError> {
        if self.keys.is_empty() {
            return Err(ChordMatcherError::EmptyKeySet { id: self.id });
        }
        if let Some(cadence) = self.repeat
            && cadence.repeat_interval_ticks == 0
        {
            return Err(ChordMatcherError::ZeroRepeatInterval { id: self.id });
        }
        Ok(())
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.id.0);
        hasher.write_u64(self.keys.len() as u64);
        for &key in &self.keys {
            key.write_blake3(hasher);
        }
        hasher.write_u64(self.sync_window_ticks);
        hasher.write_i32(self.priority);
        hasher.write_bool(self.suppress_sub_keys);
        match self.repeat {
            Some(cadence) => {
                hasher.write_bool(true);
                cadence.write_blake3(hasher);
            }
            None => {
                hasher.write_bool(false);
            }
        }
    }
}

/// Runtime state tracked per registered [`ChordId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChordState {
    /// Whether the chord is currently active (held).
    pub active: bool,
    /// Tick on which the chord transitioned into the active state.
    pub triggered_tick: u64,
    /// Next scheduled repeat tick while held, or `None` when repeat is disabled or saturated.
    pub next_repeat_tick: Option<u64>,
    /// Number of repeat events emitted during the current hold cycle.
    pub repeat_count: u64,
    /// Whether this chord was preempted by a higher-priority chord and remains suppressed until
    /// at least one of its keys is released.
    pub suppressed: bool,
}

impl ChordState {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.active);
        hasher.write_u64(self.triggered_tick);
        match self.next_repeat_tick {
            Some(tick) => {
                hasher.write_bool(true);
                hasher.write_u64(tick);
            }
            None => {
                hasher.write_bool(false);
            }
        }
        hasher.write_u64(self.repeat_count);
        hasher.write_bool(self.suppressed);
    }
}

/// Deterministic event emitted by [`ChordSequenceMatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChordEvent {
    /// All keys in the chord were pressed within its synchronization window and won arbitration.
    Triggered { id: ChordId, tick: u64 },
    /// An active chord reached its next integer-tick repeat cadence beat.
    Repeated {
        id: ChordId,
        tick: u64,
        repeat_count: u64,
    },
    /// An active chord deactivated because a key was released or it was preempted.
    Released { id: ChordId, tick: u64 },
}

impl ChordEvent {
    /// Returns the chord identifier associated with this event.
    #[must_use]
    pub const fn chord_id(self) -> ChordId {
        match self {
            Self::Triggered { id, .. } | Self::Repeated { id, .. } | Self::Released { id, .. } => {
                id
            }
        }
    }

    /// Returns the tick at which this event was emitted.
    #[must_use]
    pub const fn tick(self) -> u64 {
        match self {
            Self::Triggered { tick, .. }
            | Self::Repeated { tick, .. }
            | Self::Released { tick, .. } => tick,
        }
    }
}

#[derive(Debug, Clone)]
struct ChordMatcherPieSnapshot {
    bindings: BTreeMap<ChordId, ChordBinding>,
}

/// Deterministic simultaneous chord recognizer and integer-tick hold-to-repeat state machine.
///
/// Arbitration strictly follows `(priority DESC, ChordId ASC)` with optional subset key
/// suppression, saturating integer tick arithmetic, domain-separated BLAKE3 state hashing,
/// and zero-residue [`PieParticipant`] rollback semantics.
#[derive(Debug, Clone, Default)]
pub struct ChordSequenceMatcher {
    bindings: BTreeMap<ChordId, ChordBinding>,
    states: BTreeMap<ChordId, ChordState>,
    held_keys: BTreeMap<ChordKey, u64>,
    held_key_set: BTreeSet<ChordKey>,
    suppressed_keys: BTreeSet<ChordKey>,
    last_tick: Option<u64>,
    pie_snapshot: Option<ChordMatcherPieSnapshot>,
}

impl ChordSequenceMatcher {
    /// Creates an empty matcher with no bindings or held keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces a chord binding after validating its invariants.
    ///
    /// Rejects empty key sets and zero repeat intervals without panicking.
    pub fn register_binding(&mut self, binding: ChordBinding) -> Result<(), ChordMatcherError> {
        binding.validate()?;
        let id = binding.id;
        self.bindings.insert(id, binding);
        self.states.insert(id, ChordState::default());
        Ok(())
    }

    /// Unregisters a chord binding and removes its runtime state.
    pub fn unregister_binding(&mut self, id: ChordId) -> Option<ChordBinding> {
        let removed = self.bindings.remove(&id);
        self.states.remove(&id);
        self.recompute_suppressed_keys();
        removed
    }

    /// Removes all bindings and clears all runtime state.
    pub fn clear_bindings(&mut self) {
        self.bindings.clear();
        self.states.clear();
        self.suppressed_keys.clear();
    }

    /// Returns a registered binding by identifier.
    #[must_use]
    pub fn binding(&self, id: ChordId) -> Option<&ChordBinding> {
        self.bindings.get(&id)
    }

    /// Returns the deterministic ordered map of registered bindings.
    #[must_use]
    pub const fn bindings(&self) -> &BTreeMap<ChordId, ChordBinding> {
        &self.bindings
    }

    /// Returns the number of registered bindings.
    #[must_use]
    pub fn binding_count(&self) -> usize {
        self.bindings.len()
    }

    /// Returns the runtime state of a registered chord.
    #[must_use]
    pub fn chord_state(&self, id: ChordId) -> Option<ChordState> {
        self.states.get(&id).copied()
    }

    /// Returns the deterministic ordered map of chord runtime states.
    #[must_use]
    pub const fn states(&self) -> &BTreeMap<ChordId, ChordState> {
        &self.states
    }

    /// Returns the set of currently held keys.
    #[must_use]
    pub const fn held_keys(&self) -> &BTreeSet<ChordKey> {
        &self.held_key_set
    }

    /// Returns the tick at which `key` was pressed, if it is currently held.
    #[must_use]
    pub fn key_press_tick(&self, key: ChordKey) -> Option<u64> {
        self.held_keys.get(&key).copied()
    }

    /// Returns the set of keys currently suppressed by active high-priority chords.
    #[must_use]
    pub const fn suppressed_keys(&self) -> &BTreeSet<ChordKey> {
        &self.suppressed_keys
    }

    /// Returns `true` if `key` is currently suppressed by an active chord with `suppress_sub_keys`.
    #[must_use]
    pub fn is_key_suppressed(&self, key: ChordKey) -> bool {
        self.suppressed_keys.contains(&key)
    }

    /// Returns `true` if the given chord is currently active.
    #[must_use]
    pub fn is_chord_active(&self, id: ChordId) -> bool {
        self.states.get(&id).is_some_and(|state| state.active)
    }

    /// Returns the last monotonic tick observed by this matcher.
    #[must_use]
    pub const fn last_tick(&self) -> Option<u64> {
        self.last_tick
    }

    /// Records a digital key transition at `tick` without immediately advancing chord arbitration.
    ///
    /// - Re-pressing an already held key is safely ignored (original press tick is preserved).
    /// - Releasing a key not currently held is a safe no-op.
    /// - Tick regression (`tick < last_tick`) is safely clamped to `last_tick`.
    pub fn set_key_pressed(&mut self, key: ChordKey, pressed: bool, tick: u64) {
        let effective_tick = self.clamp_monotonic_tick(tick);
        if pressed {
            if self.held_key_set.insert(key) {
                self.held_keys.insert(key, effective_tick);
            }
        } else if self.held_key_set.remove(&key) {
            self.held_keys.remove(&key);
            for (id, binding) in &self.bindings {
                if binding.keys.contains(&key)
                    && let Some(state) = self.states.get_mut(id)
                {
                    state.suppressed = false;
                }
            }
        }
    }

    /// Convenience helper applying released keys, then pressed keys, then evaluating `tick`.
    pub fn advance_tick(
        &mut self,
        tick: u64,
        pressed: &[ChordKey],
        released: &[ChordKey],
    ) -> Vec<ChordEvent> {
        let mut out = Vec::new();
        self.advance_tick_into(tick, pressed, released, &mut out);
        out
    }

    /// Zero-allocation variant of [`Self::advance_tick`] writing events into `out`.
    pub fn advance_tick_into(
        &mut self,
        tick: u64,
        pressed: &[ChordKey],
        released: &[ChordKey],
        out: &mut Vec<ChordEvent>,
    ) {
        for &key in released {
            self.set_key_pressed(key, false, tick);
        }
        for &key in pressed {
            self.set_key_pressed(key, true, tick);
        }
        self.step_into(tick, out);
    }

    /// Evaluates chord activation, priority preemption, release, and hold-to-repeat beats at `tick`.
    #[must_use]
    pub fn step(&mut self, tick: u64) -> Vec<ChordEvent> {
        let mut out = Vec::new();
        self.step_into(tick, &mut out);
        out
    }

    /// Zero-allocation variant of [`Self::step`] writing deterministic events into `out`.
    pub fn step_into(&mut self, tick: u64, out: &mut Vec<ChordEvent>) {
        out.clear();
        let effective_tick = self.advance_monotonic_tick(tick);

        // Deterministic arbitration order: priority DESC, ChordId ASC.
        let mut ordered_ids: Vec<(Reverse<i32>, ChordId)> = self
            .bindings
            .values()
            .map(|binding| (Reverse(binding.priority), binding.id))
            .collect();
        ordered_ids.sort_unstable();

        // Phase 1: Deactivate any active chord whose required keys are no longer all held.
        for &(_, id) in &ordered_ids {
            let Some(binding) = self.bindings.get(&id) else {
                continue;
            };
            let is_active = self.states.get(&id).is_some_and(|s| s.active);
            if is_active && !self.are_all_keys_held(&binding.keys) {
                if let Some(state) = self.states.get_mut(&id) {
                    state.reset();
                }
                out.push(ChordEvent::Released {
                    id,
                    tick: effective_tick,
                });
            }
        }

        // Phase 2: Priority arbitration for active chords and newly eligible candidates.
        let mut claimed_suppressed_keys = BTreeSet::new();

        for &(_, id) in &ordered_ids {
            let Some(binding) = self.bindings.get(&id) else {
                continue;
            };
            if binding.keys.is_empty() {
                continue;
            }
            let Some(state) = self.states.get(&id).copied() else {
                continue;
            };

            let blocked_by_higher_priority = !binding.keys.is_disjoint(&claimed_suppressed_keys);

            if state.active {
                if blocked_by_higher_priority {
                    if let Some(st) = self.states.get_mut(&id) {
                        st.reset();
                        st.suppressed = true;
                    }
                    out.push(ChordEvent::Released {
                        id,
                        tick: effective_tick,
                    });
                    continue;
                }

                if binding.suppress_sub_keys {
                    for &key in &binding.keys {
                        claimed_suppressed_keys.insert(key);
                    }
                }

                if let Some(cadence) = binding.repeat
                    && cadence.is_enabled()
                    && let Some(due_tick) = state.next_repeat_tick
                    && effective_tick >= due_tick
                {
                    let next_count = state.repeat_count.saturating_add(1);
                    let next_due = effective_tick.checked_add(cadence.repeat_interval_ticks);
                    if let Some(st) = self.states.get_mut(&id) {
                        st.repeat_count = next_count;
                        st.next_repeat_tick = next_due;
                    }
                    out.push(ChordEvent::Repeated {
                        id,
                        tick: effective_tick,
                        repeat_count: next_count,
                    });
                }
                continue;
            }

            if state.suppressed {
                continue;
            }

            if blocked_by_higher_priority {
                continue;
            }

            if self.is_chord_within_sync_window(&binding.keys, binding.sync_window_ticks) {
                let next_repeat_tick = binding
                    .repeat
                    .and_then(|cadence| cadence.first_repeat_tick(effective_tick));
                if let Some(st) = self.states.get_mut(&id) {
                    st.active = true;
                    st.triggered_tick = effective_tick;
                    st.next_repeat_tick = next_repeat_tick;
                    st.repeat_count = 0;
                    st.suppressed = false;
                }
                if binding.suppress_sub_keys {
                    for &key in &binding.keys {
                        claimed_suppressed_keys.insert(key);
                    }
                }
                out.push(ChordEvent::Triggered {
                    id,
                    tick: effective_tick,
                });
            }
        }

        self.suppressed_keys = claimed_suppressed_keys;
    }

    /// Resets all transient runtime state (held keys, active chords, repeat timers, suppression)
    /// while preserving registered bindings.
    pub fn reset_runtime_state(&mut self) {
        self.held_keys.clear();
        self.held_key_set.clear();
        self.suppressed_keys.clear();
        self.last_tick = None;
        for state in self.states.values_mut() {
            state.reset();
        }
    }

    /// Writes the domain-separated deterministic state representation into `hasher`.
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(CHORD_SEQUENCE_MATCHER_HASH_DOMAIN);

        match self.last_tick {
            Some(tick) => {
                hasher.write_bool(true);
                hasher.write_u64(tick);
            }
            None => {
                hasher.write_bool(false);
            }
        }

        hasher.write_u64(self.held_keys.len() as u64);
        for (&key, &press_tick) in &self.held_keys {
            key.write_blake3(hasher);
            hasher.write_u64(press_tick);
        }

        hasher.write_u64(self.suppressed_keys.len() as u64);
        for &key in &self.suppressed_keys {
            key.write_blake3(hasher);
        }

        hasher.write_u64(self.bindings.len() as u64);
        for binding in self.bindings.values() {
            binding.write_blake3(hasher);
        }

        hasher.write_u64(self.states.len() as u64);
        for (&id, state) in &self.states {
            hasher.write_u64(id.0);
            state.write_blake3(hasher);
        }
    }

    /// Computes a domain-separated BLAKE3 digest of the full matcher state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn clamp_monotonic_tick(&self, tick: u64) -> u64 {
        match self.last_tick {
            Some(prev) if tick < prev => prev,
            _ => tick,
        }
    }

    fn advance_monotonic_tick(&mut self, tick: u64) -> u64 {
        let effective = self.clamp_monotonic_tick(tick);
        self.last_tick = Some(effective);
        effective
    }

    fn are_all_keys_held(&self, keys: &BTreeSet<ChordKey>) -> bool {
        !keys.is_empty() && keys.iter().all(|key| self.held_key_set.contains(key))
    }

    fn is_chord_within_sync_window(
        &self,
        keys: &BTreeSet<ChordKey>,
        sync_window_ticks: u64,
    ) -> bool {
        if keys.is_empty() {
            return false;
        }
        let mut min_tick = u64::MAX;
        let mut max_tick = 0_u64;
        for key in keys {
            let Some(&press_tick) = self.held_keys.get(key) else {
                return false;
            };
            if press_tick < min_tick {
                min_tick = press_tick;
            }
            if press_tick > max_tick {
                max_tick = press_tick;
            }
        }
        max_tick.saturating_sub(min_tick) <= sync_window_ticks
    }

    fn recompute_suppressed_keys(&mut self) {
        let mut next = BTreeSet::new();
        for (id, binding) in &self.bindings {
            if binding.suppress_sub_keys && self.states.get(id).is_some_and(|state| state.active) {
                for &key in &binding.keys {
                    next.insert(key);
                }
            }
        }
        self.suppressed_keys = next;
    }

    fn rebuild_states_from_bindings(&mut self) {
        self.states.clear();
        for &id in self.bindings.keys() {
            self.states.insert(id, ChordState::default());
        }
    }
}

impl PieParticipant for ChordSequenceMatcher {
    fn participant_name(&self) -> &'static str {
        "chord_sequence_matcher"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ChordMatcherPieSnapshot {
            bindings: self.bindings.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(ref snapshot) = self.pie_snapshot {
            self.bindings = snapshot.bindings.clone();
            self.rebuild_states_from_bindings();
        }
        self.reset_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.bindings = snapshot.bindings;
            self.rebuild_states_from_bindings();
        }
        self.reset_runtime_state();
    }

    fn state_hash(&self) -> [u8; 32] {
        ChordSequenceMatcher::state_hash(self)
    }
}
