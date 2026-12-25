//! Deterministic tick-window combo sequence and chord recognizer for action-game input feel.

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant};

use crate::types::{ActionId, ActionSnapshot, ActionValue};

/// Default upper bound on retained press-edge history entries inside [`ComboRecognizer`]
/// and [`ChordComboRecognizer`].
pub const DEFAULT_COMBO_HISTORY_CAPACITY: usize = 64;

/// Default integer-tick input buffer window for single-action consumption in
/// [`ChordComboRecognizer`].
pub const DEFAULT_INPUT_BUFFER_WINDOW_TICKS: u64 = 8;

/// Deterministic identifier for a registered combo sequence or chord.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComboId(pub u32);

impl ComboId {
    /// Derives a stable, cross-platform 32-bit `ComboId` from a canonical combo name.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(name.as_bytes());
        let h = hasher.finish();
        Self(((h >> 32) ^ h) as u32)
    }
}

/// Ordered sequence of actions and maximum inter-step tick gap defining a combo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComboSequence {
    pub id: ComboId,
    pub steps: Vec<ActionId>,
    pub max_gap_ticks: u64,
}

impl ComboSequence {
    /// Creates a new combo sequence definition.
    #[must_use]
    pub fn new(id: ComboId, steps: Vec<ActionId>, max_gap_ticks: u64) -> Self {
        Self {
            id,
            steps,
            max_gap_ticks,
        }
    }
}

/// Deterministic match event emitted on the exact tick a combo completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComboMatch {
    pub combo_id: ComboId,
    pub start_tick: u64,
    pub triggered_tick: u64,
    pub step_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecordedPress {
    tick: u64,
    action: ActionId,
}

/// Pure integer-tick combo sequence recognizer with zero wall-clock dependencies.
///
/// Supports registering multiple action sequences (`ActionId` list + `max_gap_ticks`),
/// feeding per-tick action edges, and resetting transient history on PIE exit/restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComboRecognizer {
    sequences: BTreeMap<ComboId, ComboSequence>,
    history: Vec<RecordedPress>,
    max_history_len: usize,
}

impl Default for ComboRecognizer {
    fn default() -> Self {
        Self::new()
    }
}

impl ComboRecognizer {
    /// Creates an empty `ComboRecognizer` with [`DEFAULT_COMBO_HISTORY_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            sequences: BTreeMap::new(),
            history: Vec::new(),
            max_history_len: DEFAULT_COMBO_HISTORY_CAPACITY,
        }
    }

    /// Registers or replaces a combo sequence by [`ComboSequence::id`].
    pub fn register_combo(&mut self, sequence: ComboSequence) {
        if sequence.steps.len() > self.max_history_len {
            self.max_history_len = sequence.steps.len();
        }
        self.sequences.insert(sequence.id, sequence);
    }

    /// Unregisters a combo sequence by `id`, returning `true` if it existed.
    pub fn unregister_combo(&mut self, id: ComboId) -> bool {
        self.sequences.remove(&id).is_some()
    }

    /// Returns the number of currently registered combo sequences.
    #[must_use]
    pub fn combo_count(&self) -> usize {
        self.sequences.len()
    }

    /// Returns the number of buffered press edges currently retained in history.
    #[must_use]
    pub fn buffered_event_count(&self) -> usize {
        self.history.len()
    }

    /// Clears all buffered press history while keeping registered combo definitions intact.
    ///
    /// Intended for PIE exit/reset to guarantee zero cross-session input leakage.
    pub fn reset_for_pie(&mut self) {
        self.history.clear();
    }

    /// Feeds a single `just_pressed` action edge at integer `tick` and returns all combos
    /// completed on this exact tick in deterministic [`ComboId`] order.
    pub fn feed_action(&mut self, action: ActionId, tick: u64) -> Vec<ComboMatch> {
        self.history.push(RecordedPress { tick, action });
        if self.history.len() > self.max_history_len {
            let excess = self.history.len() - self.max_history_len;
            self.history.drain(0..excess);
        }

        let mut matches = Vec::new();
        for seq in self.sequences.values() {
            if let Some(matched) = match_suffix(&self.history, seq) {
                matches.push(matched);
            }
        }
        matches
    }

    /// Feeds every `just_pressed` digital action from `snapshot` at `snapshot.tick` in
    /// deterministic `ActionId` order and returns all combos completed on that tick.
    pub fn feed_snapshot(&mut self, snapshot: &ActionSnapshot) -> Vec<ComboMatch> {
        let mut matches = Vec::new();
        for (&action, value) in &snapshot.actions {
            if let ActionValue::Digital(state) = value
                && state.just_pressed
            {
                matches.extend(self.feed_action(action, snapshot.tick));
            }
        }
        matches
    }

    /// Computes a deterministic 64-bit hash over registered combos and buffered history.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.sequences.len() as u64);
        for (id, seq) in &self.sequences {
            hasher.write_u32(id.0);
            hasher.write_u64(seq.max_gap_ticks);
            hasher.write_u64(seq.steps.len() as u64);
            for step in &seq.steps {
                hasher.write_u32(step.0);
            }
        }
        hasher.write_u64(self.history.len() as u64);
        for ev in &self.history {
            hasher.write_u64(ev.tick);
            hasher.write_u32(ev.action.0);
        }
        hasher.finish()
    }

    /// Feeds registered combos and buffered history into a `Blake3Hasher`.
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.sequences.len() as u64);
        for (id, seq) in &self.sequences {
            hasher.write_u32(id.0);
            hasher.write_u64(seq.max_gap_ticks);
            hasher.write_u64(seq.steps.len() as u64);
            for step in &seq.steps {
                hasher.write_u32(step.0);
            }
        }
        hasher.write_u64(self.history.len() as u64);
        for ev in &self.history {
            hasher.write_u64(ev.tick);
            hasher.write_u32(ev.action.0);
        }
    }
}

fn match_suffix(history: &[RecordedPress], seq: &ComboSequence) -> Option<ComboMatch> {
    let step_count = seq.steps.len();
    if step_count == 0 || history.len() < step_count {
        return None;
    }

    let suffix = &history[history.len() - step_count..];
    for (recorded, &expected_action) in suffix.iter().zip(seq.steps.iter()) {
        if recorded.action != expected_action {
            return None;
        }
    }

    for pair in suffix.windows(2) {
        let prev_tick = pair[0].tick;
        let curr_tick = pair[1].tick;
        if curr_tick < prev_tick || curr_tick.saturating_sub(prev_tick) > seq.max_gap_ticks {
            return None;
        }
    }

    Some(ComboMatch {
        combo_id: seq.id,
        start_tick: suffix[0].tick,
        triggered_tick: suffix[step_count - 1].tick,
        step_count,
    })
}

/// Simultaneous or near-simultaneous multi-action chord definition driven by integer `sim_tick`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChordDefinition {
    pub id: ComboId,
    /// Canonical sorted, deduplicated set of actions required to trigger this chord.
    pub actions: Vec<ActionId>,
    /// Maximum integer-tick span between the earliest and latest member press.
    pub window_ticks: u64,
    /// Higher priority chords are evaluated and consume inputs before lower priority chords.
    pub priority: i32,
    /// When `true` (default), triggering consumes member presses to prevent single-key misfires.
    pub consume_inputs: bool,
}

impl ChordDefinition {
    /// Creates a new chord definition with canonicalized action ordering and consumption enabled.
    #[must_use]
    pub fn new(id: ComboId, mut actions: Vec<ActionId>, window_ticks: u64, priority: i32) -> Self {
        actions.sort();
        actions.dedup();
        Self {
            id,
            actions,
            window_ticks,
            priority,
            consume_inputs: true,
        }
    }

    /// Configures whether matching this chord consumes its constituent buffered presses.
    #[must_use]
    pub const fn with_consume_inputs(mut self, consume: bool) -> Self {
        self.consume_inputs = consume;
        self
    }
}

/// Ordered action sequence rule with priority, tick windows, and consumption semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComboRule {
    pub id: ComboId,
    pub steps: Vec<ActionId>,
    pub max_gap_ticks: u64,
    pub max_total_ticks: Option<u64>,
    pub priority: i32,
    pub consume_inputs: bool,
}

impl ComboRule {
    /// Creates a new prioritized combo rule with input consumption enabled by default.
    #[must_use]
    pub fn new(id: ComboId, steps: Vec<ActionId>, max_gap_ticks: u64, priority: i32) -> Self {
        Self {
            id,
            steps,
            max_gap_ticks,
            max_total_ticks: None,
            priority,
            consume_inputs: true,
        }
    }

    /// Sets an optional total tick span limit from the first step to the final step.
    #[must_use]
    pub const fn with_max_total_ticks(mut self, max_total_ticks: u64) -> Self {
        self.max_total_ticks = Some(max_total_ticks);
        self
    }

    /// Configures whether matching this combo consumes its constituent buffered presses.
    #[must_use]
    pub const fn with_consume_inputs(mut self, consume: bool) -> Self {
        self.consume_inputs = consume;
        self
    }
}

/// Deterministic match event emitted on the exact integer `sim_tick` a chord triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChordMatch {
    pub chord_id: ComboId,
    pub first_tick: u64,
    pub triggered_tick: u64,
    pub action_count: usize,
    pub priority: i32,
}

/// Output of resolving chords, combo sequences, and unconsumed single actions for one `sim_tick`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputDispatchResult {
    pub sim_tick: u64,
    pub chords: Vec<ChordMatch>,
    pub combos: Vec<ComboMatch>,
    pub single_actions: Vec<ActionId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BufferedPressEntry {
    seq: u64,
    sim_tick: u64,
    action: ActionId,
    consumed: bool,
    dispatched_as_single: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChordComboPieSnapshot {
    chords: BTreeMap<ComboId, ChordDefinition>,
    combos: BTreeMap<ComboId, ComboRule>,
    buffer_window_ticks: u64,
    max_history_len: usize,
    chord_holdback_enabled: bool,
}

/// Pure integer `sim_tick` deterministic input buffer, chord, and combo sequence recognizer.
///
/// Features:
/// - Configurable integer-tick buffer, chord tolerance, and inter-step combo windows.
/// - High-priority chord evaluation and input consumption to prevent accidental single-key
///   misfires (with optional chord grace holdback for staggered chord presses).
/// - Strict anti-duplicate consumption via per-press sequence IDs and consumption flags.
/// - Full [`PieParticipant`] snapshot/reset/restore lifecycle with zero cross-session leakage.
#[derive(Debug, Clone)]
pub struct ChordComboRecognizer {
    chords: BTreeMap<ComboId, ChordDefinition>,
    combos: BTreeMap<ComboId, ComboRule>,
    history: Vec<BufferedPressEntry>,
    fired_rules: BTreeSet<(ComboId, u64)>,
    next_seq: u64,
    buffer_window_ticks: u64,
    max_history_len: usize,
    chord_holdback_enabled: bool,
    last_resolved_tick: Option<u64>,
    pie_snapshot: Option<ChordComboPieSnapshot>,
}

impl Default for ChordComboRecognizer {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for ChordComboRecognizer {
    fn eq(&self, other: &Self) -> bool {
        self.chords == other.chords
            && self.combos == other.combos
            && self.history == other.history
            && self.fired_rules == other.fired_rules
            && self.next_seq == other.next_seq
            && self.buffer_window_ticks == other.buffer_window_ticks
            && self.max_history_len == other.max_history_len
            && self.chord_holdback_enabled == other.chord_holdback_enabled
            && self.last_resolved_tick == other.last_resolved_tick
    }
}

impl Eq for ChordComboRecognizer {}

impl ChordComboRecognizer {
    /// Creates an empty recognizer with default buffer window and history capacity.
    #[must_use]
    pub fn new() -> Self {
        Self {
            chords: BTreeMap::new(),
            combos: BTreeMap::new(),
            history: Vec::new(),
            fired_rules: BTreeSet::new(),
            next_seq: 0,
            buffer_window_ticks: DEFAULT_INPUT_BUFFER_WINDOW_TICKS,
            max_history_len: DEFAULT_COMBO_HISTORY_CAPACITY,
            chord_holdback_enabled: true,
            last_resolved_tick: None,
            pie_snapshot: None,
        }
    }

    /// Creates a recognizer with a custom integer-tick buffer window.
    #[must_use]
    pub fn with_buffer_window(buffer_window_ticks: u64) -> Self {
        let mut this = Self::new();
        this.buffer_window_ticks = buffer_window_ticks;
        this
    }

    /// Updates the integer-tick window used for single-action buffering.
    pub fn set_buffer_window(&mut self, buffer_window_ticks: u64) {
        self.buffer_window_ticks = buffer_window_ticks;
    }

    /// Returns the configured integer-tick single-action buffer window.
    #[must_use]
    pub const fn buffer_window_ticks(&self) -> u64 {
        self.buffer_window_ticks
    }

    /// Enables or disables holding back single-action dispatch while a staggered chord window
    /// for that action is still open.
    pub fn set_chord_holdback(&mut self, enabled: bool) {
        self.chord_holdback_enabled = enabled;
    }

    /// Returns whether chord grace holdback is enabled.
    #[must_use]
    pub const fn chord_holdback_enabled(&self) -> bool {
        self.chord_holdback_enabled
    }

    /// Registers or replaces a chord definition by [`ChordDefinition::id`].
    pub fn register_chord(&mut self, chord: ChordDefinition) {
        if chord.actions.len() > self.max_history_len {
            self.max_history_len = chord.actions.len();
        }
        self.chords.insert(chord.id, chord);
    }

    /// Unregisters a chord definition by `id`.
    pub fn unregister_chord(&mut self, id: ComboId) -> bool {
        self.chords.remove(&id).is_some()
    }

    /// Returns the number of registered chord definitions.
    #[must_use]
    pub fn chord_count(&self) -> usize {
        self.chords.len()
    }

    /// Registers or replaces a combo sequence rule by [`ComboRule::id`].
    pub fn register_combo(&mut self, rule: ComboRule) {
        if rule.steps.len() > self.max_history_len {
            self.max_history_len = rule.steps.len();
        }
        self.combos.insert(rule.id, rule);
    }

    /// Unregisters a combo sequence rule by `id`.
    pub fn unregister_combo(&mut self, id: ComboId) -> bool {
        self.combos.remove(&id).is_some()
    }

    /// Returns the number of registered combo rules.
    #[must_use]
    pub fn combo_count(&self) -> usize {
        self.combos.len()
    }

    /// Returns `true` if at least one chord or combo rule is registered.
    #[must_use]
    pub fn has_definitions(&self) -> bool {
        !self.chords.is_empty() || !self.combos.is_empty()
    }

    /// Returns `true` when no definitions are registered and no transient state has been recorded.
    #[must_use]
    pub fn is_pristine(&self) -> bool {
        self.chords.is_empty()
            && self.combos.is_empty()
            && self.history.is_empty()
            && self.fired_rules.is_empty()
            && self.next_seq == 0
            && self.last_resolved_tick.is_none()
    }

    /// Returns the total number of retained press entries in the buffer.
    #[must_use]
    pub fn buffered_event_count(&self) -> usize {
        self.history.len()
    }

    /// Returns the number of unconsumed press entries currently in the buffer.
    #[must_use]
    pub fn unconsumed_event_count(&self) -> usize {
        self.history.iter().filter(|e| !e.consumed).count()
    }

    /// Records a single `just_pressed` action edge at integer `sim_tick`.
    pub fn push_action(&mut self, action: ActionId, sim_tick: u64) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.history.push(BufferedPressEntry {
            seq,
            sim_tick,
            action,
            consumed: false,
            dispatched_as_single: false,
        });
        if self.history.len() > self.max_history_len {
            let excess = self.history.len() - self.max_history_len;
            self.history.drain(0..excess);
            if let Some(first) = self.history.first() {
                let min_seq = first.seq;
                self.fired_rules.retain(|&(_, seq_id)| seq_id >= min_seq);
            }
        }
    }

    /// Records every `just_pressed` digital action from `snapshot` at `snapshot.tick`
    /// in deterministic `ActionId` order.
    pub fn push_snapshot(&mut self, snapshot: &ActionSnapshot) {
        for (&action, value) in &snapshot.actions {
            if let ActionValue::Digital(state) = value
                && state.just_pressed
            {
                self.push_action(action, snapshot.tick);
            }
        }
    }

    /// Feeds `snapshot` and resolves all chords, combos, and unconsumed single actions for
    /// `snapshot.tick`.
    pub fn feed_snapshot(&mut self, snapshot: &ActionSnapshot) -> InputDispatchResult {
        self.push_snapshot(snapshot);
        self.resolve_tick(snapshot.tick)
    }

    /// Resolves registered chords (highest priority first), combo sequences (highest priority
    /// first), and eligible unconsumed single actions for integer `sim_tick`.
    pub fn resolve_tick(&mut self, sim_tick: u64) -> InputDispatchResult {
        let mut result = InputDispatchResult {
            sim_tick,
            chords: Vec::new(),
            combos: Vec::new(),
            single_actions: Vec::new(),
        };

        // 1. Evaluate chords in deterministic descending priority order.
        let mut sorted_chords: Vec<ChordDefinition> = self.chords.values().cloned().collect();
        sorted_chords.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.actions.len().cmp(&a.actions.len()))
                .then_with(|| a.id.cmp(&b.id))
        });

        for chord in &sorted_chords {
            if chord.actions.is_empty() {
                continue;
            }
            let mut matched_indices = Vec::with_capacity(chord.actions.len());
            let mut all_found = true;

            for &req_action in &chord.actions {
                let found_idx = self.history.iter().enumerate().rev().find_map(|(idx, ev)| {
                    if !ev.consumed
                        && ev.action == req_action
                        && sim_tick >= ev.sim_tick
                        && sim_tick.saturating_sub(ev.sim_tick) <= chord.window_ticks
                    {
                        Some(idx)
                    } else {
                        None
                    }
                });
                if let Some(idx) = found_idx {
                    matched_indices.push(idx);
                } else {
                    all_found = false;
                    break;
                }
            }

            if !all_found {
                continue;
            }

            let mut min_tick = u64::MAX;
            let mut max_tick = 0u64;
            let mut max_seq = 0u64;
            for &idx in &matched_indices {
                let ev = self.history[idx];
                min_tick = min_tick.min(ev.sim_tick);
                max_tick = max_tick.max(ev.sim_tick);
                max_seq = max_seq.max(ev.seq);
            }

            if max_tick.saturating_sub(min_tick) > chord.window_ticks
                || sim_tick.saturating_sub(min_tick) > chord.window_ticks
            {
                continue;
            }

            if !self.fired_rules.insert((chord.id, max_seq)) {
                continue;
            }

            if chord.consume_inputs {
                for &idx in &matched_indices {
                    self.history[idx].consumed = true;
                    self.history[idx].dispatched_as_single = true;
                }
            }

            result.chords.push(ChordMatch {
                chord_id: chord.id,
                first_tick: min_tick,
                triggered_tick: sim_tick,
                action_count: chord.actions.len(),
                priority: chord.priority,
            });
        }

        // 2. Evaluate combo sequences in deterministic descending priority order.
        let mut sorted_combos: Vec<ComboRule> = self.combos.values().cloned().collect();
        sorted_combos.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.steps.len().cmp(&a.steps.len()))
                .then_with(|| a.id.cmp(&b.id))
        });

        for rule in &sorted_combos {
            let step_count = rule.steps.len();
            if step_count == 0 {
                continue;
            }

            let unconsumed_indices: Vec<usize> = self
                .history
                .iter()
                .enumerate()
                .filter_map(|(idx, ev)| {
                    if !ev.consumed && ev.sim_tick <= sim_tick {
                        Some(idx)
                    } else {
                        None
                    }
                })
                .collect();

            if unconsumed_indices.len() < step_count {
                continue;
            }

            let suffix_indices = &unconsumed_indices[unconsumed_indices.len() - step_count..];
            let mut actions_match = true;
            for (&hist_idx, &expected_action) in suffix_indices.iter().zip(rule.steps.iter()) {
                if self.history[hist_idx].action != expected_action {
                    actions_match = false;
                    break;
                }
            }
            if !actions_match {
                continue;
            }

            let mut timing_ok = true;
            for pair in suffix_indices.windows(2) {
                let prev_tick = self.history[pair[0]].sim_tick;
                let curr_tick = self.history[pair[1]].sim_tick;
                if curr_tick < prev_tick
                    || curr_tick.saturating_sub(prev_tick) > rule.max_gap_ticks
                {
                    timing_ok = false;
                    break;
                }
            }
            if !timing_ok {
                continue;
            }

            let first_ev = self.history[suffix_indices[0]];
            let last_ev = self.history[suffix_indices[step_count - 1]];
            if let Some(max_total) = rule.max_total_ticks
                && last_ev.sim_tick.saturating_sub(first_ev.sim_tick) > max_total
            {
                continue;
            }

            if !self.fired_rules.insert((rule.id, last_ev.seq)) {
                continue;
            }

            if rule.consume_inputs {
                for &hist_idx in suffix_indices {
                    self.history[hist_idx].consumed = true;
                    self.history[hist_idx].dispatched_as_single = true;
                }
            }

            result.combos.push(ComboMatch {
                combo_id: rule.id,
                start_tick: first_ev.sim_tick,
                triggered_tick: last_ev.sim_tick,
                step_count,
            });
        }

        // 3. Emit eligible unconsumed single actions (respecting chord holdback grace window).
        for idx in 0..self.history.len() {
            let ev = self.history[idx];
            if ev.consumed || ev.dispatched_as_single || ev.sim_tick > sim_tick {
                continue;
            }
            let age = sim_tick.saturating_sub(ev.sim_tick);
            if age > self.buffer_window_ticks {
                continue;
            }
            if self.chord_holdback_enabled {
                let hold_window = self.max_chord_window_for(ev.action);
                if hold_window > 0 && age < hold_window {
                    continue;
                }
            }
            self.history[idx].dispatched_as_single = true;
            result.single_actions.push(ev.action);
        }

        self.last_resolved_tick = Some(sim_tick);
        result
    }

    /// Returns `true` if an unconsumed press of `action` exists within `window_ticks` of
    /// `sim_tick` and is not currently held back waiting for a higher-priority chord.
    #[must_use]
    pub fn is_action_buffered(
        &self,
        action: ActionId,
        sim_tick: u64,
        window_ticks: u64,
    ) -> bool {
        let hold_window = if self.chord_holdback_enabled {
            self.max_chord_window_for(action)
        } else {
            0
        };
        self.history.iter().any(|ev| {
            !ev.consumed
                && ev.action == action
                && sim_tick >= ev.sim_tick
                && sim_tick.saturating_sub(ev.sim_tick) <= window_ticks
                && (hold_window == 0 || sim_tick.saturating_sub(ev.sim_tick) >= hold_window)
        })
    }

    /// Consumes the oldest unconsumed buffered press of `action` within `window_ticks` of
    /// `sim_tick`.
    ///
    /// Guarantees strict anti-duplicate consumption: once consumed, the same press cannot be
    /// consumed again by another call, chord, or combo rule.
    pub fn consume_buffered_action(
        &mut self,
        action: ActionId,
        sim_tick: u64,
        window_ticks: u64,
    ) -> bool {
        let hold_window = if self.chord_holdback_enabled {
            self.max_chord_window_for(action)
        } else {
            0
        };
        for ev in &mut self.history {
            if !ev.consumed
                && ev.action == action
                && sim_tick >= ev.sim_tick
                && sim_tick.saturating_sub(ev.sim_tick) <= window_ticks
                && (hold_window == 0 || sim_tick.saturating_sub(ev.sim_tick) >= hold_window)
            {
                ev.consumed = true;
                ev.dispatched_as_single = true;
                return true;
            }
        }
        false
    }

    /// Removes buffered press entries strictly older than `max_age_ticks` relative to `sim_tick`.
    pub fn prune_expired(&mut self, sim_tick: u64, max_age_ticks: u64) {
        self.history.retain(|ev| {
            sim_tick < ev.sim_tick || sim_tick.saturating_sub(ev.sim_tick) <= max_age_ticks
        });
        if let Some(first) = self.history.first() {
            let min_seq = first.seq;
            self.fired_rules.retain(|&(_, seq_id)| seq_id >= min_seq);
        } else {
            self.fired_rules.clear();
        }
    }

    /// Clears all transient buffered presses, fired-rule tracking, and sequence counters while
    /// preserving registered chord and combo definitions.
    pub fn reset_for_pie(&mut self) {
        self.history.clear();
        self.fired_rules.clear();
        self.next_seq = 0;
        self.last_resolved_tick = None;
    }

    /// Computes a deterministic 64-bit hash over definitions, configuration, and buffer state.
    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.buffer_window_ticks);
        hasher.write_u64(self.max_history_len as u64);
        hasher.write_bytes(&[u8::from(self.chord_holdback_enabled)]);
        hasher.write_u64(self.next_seq);
        match self.last_resolved_tick {
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_u64(self.chords.len() as u64);
        for (id, chord) in &self.chords {
            hasher.write_u32(id.0);
            hasher.write_u64(chord.window_ticks);
            hasher.write_i32(chord.priority);
            hasher.write_bytes(&[u8::from(chord.consume_inputs)]);
            hasher.write_u64(chord.actions.len() as u64);
            for a in &chord.actions {
                hasher.write_u32(a.0);
            }
        }
        hasher.write_u64(self.combos.len() as u64);
        for (id, rule) in &self.combos {
            hasher.write_u32(id.0);
            hasher.write_u64(rule.max_gap_ticks);
            match rule.max_total_ticks {
                Some(t) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u64(t);
                }
                None => hasher.write_bytes(&[0]),
            }
            hasher.write_i32(rule.priority);
            hasher.write_bytes(&[u8::from(rule.consume_inputs)]);
            hasher.write_u64(rule.steps.len() as u64);
            for step in &rule.steps {
                hasher.write_u32(step.0);
            }
        }
        hasher.write_u64(self.history.len() as u64);
        for ev in &self.history {
            hasher.write_u64(ev.seq);
            hasher.write_u64(ev.sim_tick);
            hasher.write_u32(ev.action.0);
            hasher.write_bytes(&[u8::from(ev.consumed), u8::from(ev.dispatched_as_single)]);
        }
        hasher.write_u64(self.fired_rules.len() as u64);
        for &(id, seq) in &self.fired_rules {
            hasher.write_u32(id.0);
            hasher.write_u64(seq);
        }
        hasher.finish()
    }

    /// Feeds all definitions, configuration, and buffer state into a `Blake3Hasher`.
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.buffer_window_ticks);
        hasher.write_u64(self.max_history_len as u64);
        hasher.write_bool(self.chord_holdback_enabled);
        hasher.write_u64(self.next_seq);
        match self.last_resolved_tick {
            Some(t) => {
                hasher.write_bool(true);
                hasher.write_u64(t);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u64(self.chords.len() as u64);
        for (id, chord) in &self.chords {
            hasher.write_u32(id.0);
            hasher.write_u64(chord.window_ticks);
            hasher.write_i32(chord.priority);
            hasher.write_bool(chord.consume_inputs);
            hasher.write_u64(chord.actions.len() as u64);
            for a in &chord.actions {
                hasher.write_u32(a.0);
            }
        }
        hasher.write_u64(self.combos.len() as u64);
        for (id, rule) in &self.combos {
            hasher.write_u32(id.0);
            hasher.write_u64(rule.max_gap_ticks);
            match rule.max_total_ticks {
                Some(t) => {
                    hasher.write_bool(true);
                    hasher.write_u64(t);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_i32(rule.priority);
            hasher.write_bool(rule.consume_inputs);
            hasher.write_u64(rule.steps.len() as u64);
            for step in &rule.steps {
                hasher.write_u32(step.0);
            }
        }
        hasher.write_u64(self.history.len() as u64);
        for ev in &self.history {
            hasher.write_u64(ev.seq);
            hasher.write_u64(ev.sim_tick);
            hasher.write_u32(ev.action.0);
            hasher.write_bool(ev.consumed);
            hasher.write_bool(ev.dispatched_as_single);
        }
        hasher.write_u64(self.fired_rules.len() as u64);
        for &(id, seq) in &self.fired_rules {
            hasher.write_u32(id.0);
            hasher.write_u64(seq);
        }
    }

    fn max_chord_window_for(&self, action: ActionId) -> u64 {
        let mut max_win = 0u64;
        for chord in self.chords.values() {
            if chord.actions.len() >= 2 && chord.actions.binary_search(&action).is_ok() {
                max_win = max_win.max(chord.window_ticks);
            }
        }
        max_win
    }
}

impl PieParticipant for ChordComboRecognizer {
    fn participant_name(&self) -> &'static str {
        "input_chord_combo"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ChordComboPieSnapshot {
            chords: self.chords.clone(),
            combos: self.combos.clone(),
            buffer_window_ticks: self.buffer_window_ticks,
            max_history_len: self.max_history_len,
            chord_holdback_enabled: self.chord_holdback_enabled,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.chords = snapshot.chords;
            self.combos = snapshot.combos;
            self.buffer_window_ticks = snapshot.buffer_window_ticks;
            self.max_history_len = snapshot.max_history_len;
            self.chord_holdback_enabled = snapshot.chord_holdback_enabled;
        }
        self.reset_for_pie();
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}
