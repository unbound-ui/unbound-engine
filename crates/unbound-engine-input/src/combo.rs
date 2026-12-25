//! Deterministic tick-window combo sequence recognizer for action-game input feel.

use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::types::{ActionId, ActionSnapshot, ActionValue};

/// Default upper bound on retained press-edge history entries inside [`ComboRecognizer`].
pub const DEFAULT_COMBO_HISTORY_CAPACITY: usize = 64;

/// Deterministic identifier for a registered combo sequence.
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
