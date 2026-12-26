use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant};

use crate::types::{ActionId, ActionSnapshot, ActionValue};

pub const DEFAULT_COMBO_HISTORY_CAPACITY: usize = 64;

pub const DEFAULT_INPUT_BUFFER_WINDOW_TICKS: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComboId(pub u32);

impl ComboId {
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(name.as_bytes());
        let h = hasher.finish();
        Self(((h >> 32) ^ h) as u32)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComboSequence {
    pub id: ComboId,
    pub steps: Vec<ActionId>,
    pub max_gap_ticks: u64,
}

impl ComboSequence {
    #[must_use]
    pub fn new(id: ComboId, steps: Vec<ActionId>, max_gap_ticks: u64) -> Self {
        Self {
            id,
            steps,
            max_gap_ticks,
        }
    }
}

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
    #[must_use]
    pub fn new() -> Self {
        Self {
            sequences: BTreeMap::new(),
            history: Vec::new(),
            max_history_len: DEFAULT_COMBO_HISTORY_CAPACITY,
        }
    }

    pub fn register_combo(&mut self, sequence: ComboSequence) {
        if sequence.steps.len() > self.max_history_len {
            self.max_history_len = sequence.steps.len();
        }
        self.sequences.insert(sequence.id, sequence);
    }

    pub fn unregister_combo(&mut self, id: ComboId) -> bool {
        self.sequences.remove(&id).is_some()
    }

    #[must_use]
    pub fn combo_count(&self) -> usize {
        self.sequences.len()
    }

    #[must_use]
    pub fn buffered_event_count(&self) -> usize {
        self.history.len()
    }

    pub fn reset_for_pie(&mut self) {
        self.history.clear();
    }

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChordDefinition {
    pub id: ComboId,
    pub actions: Vec<ActionId>,
    pub window_ticks: u64,
    pub priority: i32,
    pub consume_inputs: bool,
}

impl ChordDefinition {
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

    #[must_use]
    pub const fn with_consume_inputs(mut self, consume: bool) -> Self {
        self.consume_inputs = consume;
        self
    }
}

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

    #[must_use]
    pub const fn with_max_total_ticks(mut self, max_total_ticks: u64) -> Self {
        self.max_total_ticks = Some(max_total_ticks);
        self
    }

    #[must_use]
    pub const fn with_consume_inputs(mut self, consume: bool) -> Self {
        self.consume_inputs = consume;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChordMatch {
    pub chord_id: ComboId,
    pub first_tick: u64,
    pub triggered_tick: u64,
    pub action_count: usize,
    pub priority: i32,
}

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

    #[must_use]
    pub fn with_buffer_window(buffer_window_ticks: u64) -> Self {
        let mut this = Self::new();
        this.buffer_window_ticks = buffer_window_ticks;
        this
    }

    pub fn set_buffer_window(&mut self, buffer_window_ticks: u64) {
        self.buffer_window_ticks = buffer_window_ticks;
    }

    #[must_use]
    pub const fn buffer_window_ticks(&self) -> u64 {
        self.buffer_window_ticks
    }

    pub fn set_chord_holdback(&mut self, enabled: bool) {
        self.chord_holdback_enabled = enabled;
    }

    #[must_use]
    pub const fn chord_holdback_enabled(&self) -> bool {
        self.chord_holdback_enabled
    }

    pub fn register_chord(&mut self, chord: ChordDefinition) {
        if chord.actions.len() > self.max_history_len {
            self.max_history_len = chord.actions.len();
        }
        self.chords.insert(chord.id, chord);
    }

    pub fn unregister_chord(&mut self, id: ComboId) -> bool {
        self.chords.remove(&id).is_some()
    }

    #[must_use]
    pub fn chord_count(&self) -> usize {
        self.chords.len()
    }

    pub fn register_combo(&mut self, rule: ComboRule) {
        if rule.steps.len() > self.max_history_len {
            self.max_history_len = rule.steps.len();
        }
        self.combos.insert(rule.id, rule);
    }

    pub fn unregister_combo(&mut self, id: ComboId) -> bool {
        self.combos.remove(&id).is_some()
    }

    #[must_use]
    pub fn combo_count(&self) -> usize {
        self.combos.len()
    }

    #[must_use]
    pub fn has_definitions(&self) -> bool {
        !self.chords.is_empty() || !self.combos.is_empty()
    }

    #[must_use]
    pub fn is_pristine(&self) -> bool {
        self.chords.is_empty()
            && self.combos.is_empty()
            && self.history.is_empty()
            && self.fired_rules.is_empty()
            && self.next_seq == 0
            && self.last_resolved_tick.is_none()
    }

    #[must_use]
    pub fn buffered_event_count(&self) -> usize {
        self.history.len()
    }

    #[must_use]
    pub fn unconsumed_event_count(&self) -> usize {
        self.history.iter().filter(|e| !e.consumed).count()
    }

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

    pub fn push_snapshot(&mut self, snapshot: &ActionSnapshot) {
        for (&action, value) in &snapshot.actions {
            if let ActionValue::Digital(state) = value
                && state.just_pressed
            {
                self.push_action(action, snapshot.tick);
            }
        }
    }

    pub fn feed_snapshot(&mut self, snapshot: &ActionSnapshot) -> InputDispatchResult {
        self.push_snapshot(snapshot);
        self.resolve_tick(snapshot.tick)
    }

    pub fn resolve_tick(&mut self, sim_tick: u64) -> InputDispatchResult {
        let mut result = InputDispatchResult {
            sim_tick,
            chords: Vec::new(),
            combos: Vec::new(),
            single_actions: Vec::new(),
        };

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
                if curr_tick < prev_tick || curr_tick.saturating_sub(prev_tick) > rule.max_gap_ticks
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

    #[must_use]
    pub fn is_action_buffered(&self, action: ActionId, sim_tick: u64, window_ticks: u64) -> bool {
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

    pub fn reset_for_pie(&mut self) {
        self.history.clear();
        self.fired_rules.clear();
        self.next_seq = 0;
        self.last_resolved_tick = None;
    }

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
            hasher.write_bytes(&chord.priority.to_le_bytes());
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
            hasher.write_bytes(&rule.priority.to_le_bytes());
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

impl ChordComboRecognizer {
    pub(crate) fn encode_snapshot(&self, w: &mut crate::time_machine::BinWriter) {
        w.write_usize(self.chords.len());
        for (&id, chord) in &self.chords {
            w.write_u32(id.0);
            w.write_usize(chord.actions.len());
            for &action in &chord.actions {
                w.write_u32(action.0);
            }
            w.write_u64(chord.window_ticks);
            w.write_i32(chord.priority);
            w.write_bool(chord.consume_inputs);
        }

        w.write_usize(self.combos.len());
        for (&id, rule) in &self.combos {
            w.write_u32(id.0);
            w.write_usize(rule.steps.len());
            for &step in &rule.steps {
                w.write_u32(step.0);
            }
            w.write_u64(rule.max_gap_ticks);
            w.write_opt_u64(rule.max_total_ticks);
            w.write_i32(rule.priority);
            w.write_bool(rule.consume_inputs);
        }

        w.write_usize(self.history.len());
        for entry in &self.history {
            w.write_u64(entry.seq);
            w.write_u64(entry.sim_tick);
            w.write_u32(entry.action.0);
            w.write_bool(entry.consumed);
            w.write_bool(entry.dispatched_as_single);
        }

        w.write_usize(self.fired_rules.len());
        for &(id, tick) in &self.fired_rules {
            w.write_u32(id.0);
            w.write_u64(tick);
        }

        w.write_u64(self.next_seq);
        w.write_u64(self.buffer_window_ticks);
        w.write_usize(self.max_history_len);
        w.write_bool(self.chord_holdback_enabled);
        w.write_opt_u64(self.last_resolved_tick);
    }

    pub(crate) fn decode_snapshot(
        r: &mut crate::time_machine::BinReader<'_>,
    ) -> Result<Self, String> {
        let chords_len = r.read_len()?;
        let mut chords = BTreeMap::new();
        for _ in 0..chords_len {
            let id = ComboId(r.read_u32()?);
            let act_len = r.read_len()?;
            let mut actions = Vec::with_capacity(act_len);
            for _ in 0..act_len {
                actions.push(ActionId(r.read_u32()?));
            }
            let window_ticks = r.read_u64()?;
            let priority = r.read_i32()?;
            let consume_inputs = r.read_bool()?;
            chords.insert(
                id,
                ChordDefinition {
                    id,
                    actions,
                    window_ticks,
                    priority,
                    consume_inputs,
                },
            );
        }

        let combos_len = r.read_len()?;
        let mut combos = BTreeMap::new();
        for _ in 0..combos_len {
            let id = ComboId(r.read_u32()?);
            let step_len = r.read_len()?;
            let mut steps = Vec::with_capacity(step_len);
            for _ in 0..step_len {
                steps.push(ActionId(r.read_u32()?));
            }
            let max_gap_ticks = r.read_u64()?;
            let max_total_ticks = r.read_opt_u64()?;
            let priority = r.read_i32()?;
            let consume_inputs = r.read_bool()?;
            combos.insert(
                id,
                ComboRule {
                    id,
                    steps,
                    max_gap_ticks,
                    max_total_ticks,
                    priority,
                    consume_inputs,
                },
            );
        }

        let hist_len = r.read_len()?;
        let mut history = Vec::with_capacity(hist_len);
        for _ in 0..hist_len {
            history.push(BufferedPressEntry {
                seq: r.read_u64()?,
                sim_tick: r.read_u64()?,
                action: ActionId(r.read_u32()?),
                consumed: r.read_bool()?,
                dispatched_as_single: r.read_bool()?,
            });
        }

        let fired_len = r.read_len()?;
        let mut fired_rules = BTreeSet::new();
        for _ in 0..fired_len {
            let id = ComboId(r.read_u32()?);
            let tick = r.read_u64()?;
            fired_rules.insert((id, tick));
        }

        let next_seq = r.read_u64()?;
        let buffer_window_ticks = r.read_u64()?;
        let max_history_len = r.read_len()?;
        let chord_holdback_enabled = r.read_bool()?;
        let last_resolved_tick = r.read_opt_u64()?;

        Ok(Self {
            chords,
            combos,
            history,
            fired_rules,
            next_seq,
            buffer_window_ticks,
            max_history_len,
            chord_holdback_enabled,
            last_resolved_tick,
            pie_snapshot: None,
        })
    }
}
