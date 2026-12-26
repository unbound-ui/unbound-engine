use std::collections::BTreeMap;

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
        let mut matches = Vec::new();
        self.feed_action_append(action, tick, &mut matches);
        matches
    }

    pub fn feed_action_into(&mut self, action: ActionId, tick: u64, out: &mut Vec<ComboMatch>) {
        out.clear();
        self.feed_action_append(action, tick, out);
    }

    fn feed_action_append(&mut self, action: ActionId, tick: u64, out: &mut Vec<ComboMatch>) {
        self.history.push(RecordedPress { tick, action });
        if self.history.len() > self.max_history_len {
            let excess = self.history.len() - self.max_history_len;
            self.history.drain(0..excess);
        }

        for seq in self.sequences.values() {
            if let Some(matched) = match_suffix(&self.history, seq) {
                out.push(matched);
            }
        }
    }

    pub fn feed_snapshot(&mut self, snapshot: &ActionSnapshot) -> Vec<ComboMatch> {
        let mut matches = Vec::new();
        self.feed_snapshot_into(snapshot, &mut matches);
        matches
    }

    pub fn feed_snapshot_into(&mut self, snapshot: &ActionSnapshot, out: &mut Vec<ComboMatch>) {
        out.clear();
        for (&action, value) in &snapshot.actions {
            if let ActionValue::Digital(state) = value
                && state.just_pressed
            {
                self.feed_action_append(action, snapshot.tick, out);
            }
        }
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
pub(crate) struct BufferedPressEntry {
    pub(crate) seq: u64,
    pub(crate) sim_tick: u64,
    pub(crate) action: ActionId,
    pub(crate) consumed: bool,
    pub(crate) dispatched_as_single: bool,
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
    pub(crate) chords: BTreeMap<ComboId, ChordDefinition>,
    pub(crate) combos: BTreeMap<ComboId, ComboRule>,
    pub(crate) history: Vec<BufferedPressEntry>,
    pub(crate) fired_rules: Vec<(ComboId, u64)>,
    pub(crate) next_seq: u64,
    pub(crate) buffer_window_ticks: u64,
    pub(crate) max_history_len: usize,
    pub(crate) chord_holdback_enabled: bool,
    pub(crate) last_resolved_tick: Option<u64>,
    pie_snapshot: Option<ChordComboPieSnapshot>,
    scratch_chord_ids: Vec<ComboId>,
    scratch_combo_ids: Vec<ComboId>,
    scratch_matched_indices: Vec<usize>,
    scratch_unconsumed_indices: Vec<usize>,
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
            fired_rules: Vec::new(),
            next_seq: 0,
            buffer_window_ticks: DEFAULT_INPUT_BUFFER_WINDOW_TICKS,
            max_history_len: DEFAULT_COMBO_HISTORY_CAPACITY,
            chord_holdback_enabled: true,
            last_resolved_tick: None,
            pie_snapshot: None,
            scratch_chord_ids: Vec::new(),
            scratch_combo_ids: Vec::new(),
            scratch_matched_indices: Vec::new(),
            scratch_unconsumed_indices: Vec::new(),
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

    pub(crate) fn insert_fired_rule(&mut self, id: ComboId, seq: u64) -> bool {
        let key = (id, seq);
        match self.fired_rules.binary_search(&key) {
            Ok(_) => false,
            Err(idx) => {
                self.fired_rules.insert(idx, key);
                true
            }
        }
    }

    pub fn feed_snapshot(&mut self, snapshot: &ActionSnapshot) -> InputDispatchResult {
        self.push_snapshot(snapshot);
        self.resolve_tick(snapshot.tick)
    }

    pub fn feed_snapshot_into(&mut self, snapshot: &ActionSnapshot, out: &mut InputDispatchResult) {
        self.push_snapshot(snapshot);
        self.resolve_tick_into(snapshot.tick, out);
    }

    pub fn resolve_tick(&mut self, sim_tick: u64) -> InputDispatchResult {
        let mut result = InputDispatchResult::default();
        self.resolve_tick_into(sim_tick, &mut result);
        result
    }

    pub fn resolve_tick_into(&mut self, sim_tick: u64, out: &mut InputDispatchResult) {
        out.sim_tick = sim_tick;
        out.chords.clear();
        out.combos.clear();
        out.single_actions.clear();

        if !self.chords.is_empty() {
            self.scratch_chord_ids.clear();
            self.scratch_chord_ids.extend(self.chords.keys().copied());
            let chords = &self.chords;
            self.scratch_chord_ids.sort_unstable_by(|a, b| {
                let ca = &chords[a];
                let cb = &chords[b];
                cb.priority
                    .cmp(&ca.priority)
                    .then_with(|| cb.actions.len().cmp(&ca.actions.len()))
                    .then_with(|| ca.id.cmp(&cb.id))
            });

            for i in 0..self.scratch_chord_ids.len() {
                let chord_id = self.scratch_chord_ids[i];
                let Some(chord) = self.chords.get(&chord_id) else {
                    continue;
                };
                if chord.actions.is_empty() {
                    continue;
                }
                self.scratch_matched_indices.clear();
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
                        self.scratch_matched_indices.push(idx);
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
                for &idx in &self.scratch_matched_indices {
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

                let key = (chord.id, max_seq);
                match self.fired_rules.binary_search(&key) {
                    Ok(_) => continue,
                    Err(ins) => self.fired_rules.insert(ins, key),
                }

                if chord.consume_inputs {
                    for &idx in &self.scratch_matched_indices {
                        self.history[idx].consumed = true;
                        self.history[idx].dispatched_as_single = true;
                    }
                }

                out.chords.push(ChordMatch {
                    chord_id: chord.id,
                    first_tick: min_tick,
                    triggered_tick: sim_tick,
                    action_count: chord.actions.len(),
                    priority: chord.priority,
                });
            }
        }

        if !self.combos.is_empty() {
            self.scratch_combo_ids.clear();
            self.scratch_combo_ids.extend(self.combos.keys().copied());
            let combos = &self.combos;
            self.scratch_combo_ids.sort_unstable_by(|a, b| {
                let ra = &combos[a];
                let rb = &combos[b];
                rb.priority
                    .cmp(&ra.priority)
                    .then_with(|| rb.steps.len().cmp(&ra.steps.len()))
                    .then_with(|| ra.id.cmp(&rb.id))
            });

            let mut unconsumed_dirty = true;
            for i in 0..self.scratch_combo_ids.len() {
                let rule_id = self.scratch_combo_ids[i];
                let Some(rule) = self.combos.get(&rule_id) else {
                    continue;
                };
                let step_count = rule.steps.len();
                if step_count == 0 {
                    continue;
                }

                if unconsumed_dirty {
                    self.scratch_unconsumed_indices.clear();
                    for (idx, ev) in self.history.iter().enumerate() {
                        if !ev.consumed && ev.sim_tick <= sim_tick {
                            self.scratch_unconsumed_indices.push(idx);
                        }
                    }
                    unconsumed_dirty = false;
                }

                if self.scratch_unconsumed_indices.len() < step_count {
                    continue;
                }

                let suffix_start = self.scratch_unconsumed_indices.len() - step_count;
                let suffix_indices = &self.scratch_unconsumed_indices[suffix_start..];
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

                let key = (rule.id, last_ev.seq);
                match self.fired_rules.binary_search(&key) {
                    Ok(_) => continue,
                    Err(ins) => self.fired_rules.insert(ins, key),
                }

                if rule.consume_inputs {
                    for &hist_idx in suffix_indices {
                        self.history[hist_idx].consumed = true;
                        self.history[hist_idx].dispatched_as_single = true;
                    }
                    unconsumed_dirty = true;
                }

                out.combos.push(ComboMatch {
                    combo_id: rule.id,
                    start_tick: first_ev.sim_tick,
                    triggered_tick: last_ev.sim_tick,
                    step_count,
                });
            }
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
            out.single_actions.push(ev.action);
        }

        self.last_resolved_tick = Some(sim_tick);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComboStep {
    pub action: ActionId,
    pub max_gap_ticks: u64,
}

impl ComboStep {
    #[must_use]
    pub const fn new(action: ActionId, max_gap_ticks: u64) -> Self {
        Self {
            action,
            max_gap_ticks,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComboMatcherRule {
    pub id: ComboId,
    pub steps: Vec<ComboStep>,
    pub max_total_ticks: Option<u64>,
    pub max_intervening_actions: usize,
    pub priority: i32,
    pub consume_inputs: bool,
    pub cooldown_ticks: u64,
}

impl ComboMatcherRule {
    #[must_use]
    pub fn new(id: ComboId, steps: Vec<ComboStep>, priority: i32) -> Self {
        Self {
            id,
            steps,
            max_total_ticks: None,
            max_intervening_actions: 0,
            priority,
            consume_inputs: true,
            cooldown_ticks: 0,
        }
    }

    #[must_use]
    pub fn from_actions(
        id: ComboId,
        actions: Vec<ActionId>,
        max_gap_ticks: u64,
        priority: i32,
    ) -> Self {
        let steps = actions
            .into_iter()
            .map(|action| ComboStep::new(action, max_gap_ticks))
            .collect();
        Self::new(id, steps, priority)
    }

    #[must_use]
    pub const fn with_max_total_ticks(mut self, max_total_ticks: u64) -> Self {
        self.max_total_ticks = Some(max_total_ticks);
        self
    }

    #[must_use]
    pub const fn with_max_intervening_actions(mut self, max_intervening_actions: usize) -> Self {
        self.max_intervening_actions = max_intervening_actions;
        self
    }

    #[must_use]
    pub const fn with_consume_inputs(mut self, consume_inputs: bool) -> Self {
        self.consume_inputs = consume_inputs;
        self
    }

    #[must_use]
    pub const fn with_cooldown_ticks(mut self, cooldown_ticks: u64) -> Self {
        self.cooldown_ticks = cooldown_ticks;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComboSequenceMatch {
    pub combo_id: ComboId,
    pub start_tick: u64,
    pub triggered_tick: u64,
    pub step_count: usize,
    pub intervening_count: usize,
    pub priority: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComboProgress {
    pub combo_id: ComboId,
    pub matched_steps: usize,
    pub total_steps: usize,
    pub next_action: Option<ActionId>,
    pub remaining_gap_ticks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MatcherInputEntry {
    seq: u64,
    tick: u64,
    action: ActionId,
    consumed: bool,
}

#[derive(Debug, Clone)]
pub struct ComboSequenceMatcher {
    rules: BTreeMap<ComboId, ComboMatcherRule>,
    history: Vec<MatcherInputEntry>,
    last_fired_tick: BTreeMap<ComboId, u64>,
    fired_markers: Vec<(ComboId, u64)>,
    next_seq: u64,
    max_history_len: usize,
    scratch_rule_ids: Vec<ComboId>,
    scratch_unconsumed: Vec<usize>,
    scratch_matched: Vec<usize>,
}

impl PartialEq for ComboSequenceMatcher {
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules
            && self.history == other.history
            && self.last_fired_tick == other.last_fired_tick
            && self.fired_markers == other.fired_markers
            && self.next_seq == other.next_seq
            && self.max_history_len == other.max_history_len
    }
}

impl Eq for ComboSequenceMatcher {}

impl Default for ComboSequenceMatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ComboSequenceMatcher {
    #[must_use]
    pub fn new() -> Self {
        Self::with_history_capacity(DEFAULT_COMBO_HISTORY_CAPACITY)
    }

    #[must_use]
    pub fn with_history_capacity(max_history_len: usize) -> Self {
        Self {
            rules: BTreeMap::new(),
            history: Vec::new(),
            last_fired_tick: BTreeMap::new(),
            fired_markers: Vec::new(),
            next_seq: 0,
            max_history_len: max_history_len.max(1),
            scratch_rule_ids: Vec::new(),
            scratch_unconsumed: Vec::new(),
            scratch_matched: Vec::new(),
        }
    }

    pub fn register_rule(&mut self, rule: ComboMatcherRule) {
        let min_cap = rule
            .steps
            .len()
            .saturating_add(rule.max_intervening_actions);
        if min_cap > self.max_history_len {
            self.max_history_len = min_cap;
        }
        self.rules.insert(rule.id, rule);
    }

    pub fn unregister_rule(&mut self, id: ComboId) -> bool {
        self.last_fired_tick.remove(&id);
        self.rules.remove(&id).is_some()
    }

    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    pub fn reset_for_pie(&mut self) {
        self.history.clear();
        self.last_fired_tick.clear();
        self.fired_markers.clear();
        self.next_seq = 0;
    }

    pub fn prune_expired(&mut self, current_tick: u64, max_age_ticks: u64) {
        self.history.retain(|entry| {
            current_tick < entry.tick || current_tick.saturating_sub(entry.tick) <= max_age_ticks
        });
        if let Some(first) = self.history.first() {
            let min_seq = first.seq;
            self.fired_markers.retain(|&(_, seq)| seq >= min_seq);
        } else {
            self.fired_markers.clear();
        }
    }

    pub fn feed_action(&mut self, action: ActionId, tick: u64) -> Vec<ComboSequenceMatch> {
        let mut matches = Vec::new();
        self.feed_action_append(action, tick, &mut matches);
        matches
    }

    pub fn feed_action_into(
        &mut self,
        action: ActionId,
        tick: u64,
        out: &mut Vec<ComboSequenceMatch>,
    ) {
        out.clear();
        self.feed_action_append(action, tick, out);
    }

    fn feed_action_append(
        &mut self,
        action: ActionId,
        tick: u64,
        out: &mut Vec<ComboSequenceMatch>,
    ) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.history.push(MatcherInputEntry {
            seq,
            tick,
            action,
            consumed: false,
        });
        if self.history.len() > self.max_history_len {
            let excess = self.history.len() - self.max_history_len;
            self.history.drain(0..excess);
            if let Some(first) = self.history.first() {
                let min_seq = first.seq;
                self.fired_markers.retain(|&(_, s)| s >= min_seq);
            }
        }
        self.evaluate_at_tick_append(tick, out);
    }

    pub fn feed_snapshot(&mut self, snapshot: &ActionSnapshot) -> Vec<ComboSequenceMatch> {
        let mut matches = Vec::new();
        self.feed_snapshot_into(snapshot, &mut matches);
        matches
    }

    pub fn feed_snapshot_into(
        &mut self,
        snapshot: &ActionSnapshot,
        out: &mut Vec<ComboSequenceMatch>,
    ) {
        out.clear();
        for (&action, value) in &snapshot.actions {
            if let ActionValue::Digital(state) = value
                && state.just_pressed
            {
                self.feed_action_append(action, snapshot.tick, out);
            }
        }
    }

    #[must_use]
    pub fn progress(&self, combo_id: ComboId, current_tick: u64) -> Option<ComboProgress> {
        let rule = self.rules.get(&combo_id)?;
        if rule.steps.len() < 2 {
            return None;
        }
        if let Some(&last_fired) = self.last_fired_tick.get(&combo_id)
            && rule.cooldown_ticks > 0
            && current_tick < last_fired.saturating_add(rule.cooldown_ticks)
        {
            return None;
        }

        let has_unconsumed = self
            .history
            .iter()
            .any(|entry| !entry.consumed && entry.tick <= current_tick);
        if !has_unconsumed {
            return None;
        }

        for matched_len in (1..rule.steps.len()).rev() {
            let prefix = &rule.steps[..matched_len];
            let Some((first_tick, last_tick)) = match_steps_ending_at_tick_span(
                &self.history,
                current_tick,
                prefix,
                rule.max_intervening_actions,
            ) else {
                continue;
            };
            let next_step = rule.steps[matched_len];
            let elapsed_since_last = current_tick.saturating_sub(last_tick);
            if elapsed_since_last > next_step.max_gap_ticks {
                continue;
            }
            let mut remaining = next_step.max_gap_ticks.saturating_sub(elapsed_since_last);
            if let Some(max_total) = rule.max_total_ticks {
                let total_elapsed = current_tick.saturating_sub(first_tick);
                if total_elapsed > max_total {
                    continue;
                }
                remaining = remaining.min(max_total.saturating_sub(total_elapsed));
            }
            return Some(ComboProgress {
                combo_id,
                matched_steps: matched_len,
                total_steps: rule.steps.len(),
                next_action: Some(next_step.action),
                remaining_gap_ticks: remaining,
            });
        }
        None
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.max_history_len as u64);
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.rules.len() as u64);
        for (id, rule) in &self.rules {
            hasher.write_u32(id.0);
            hasher.write_u64(rule.steps.len() as u64);
            for step in &rule.steps {
                hasher.write_u32(step.action.0);
                hasher.write_u64(step.max_gap_ticks);
            }
            match rule.max_total_ticks {
                Some(t) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u64(t);
                }
                None => hasher.write_bytes(&[0]),
            }
            hasher.write_u64(rule.max_intervening_actions as u64);
            hasher.write_bytes(&rule.priority.to_le_bytes());
            hasher.write_bytes(&[u8::from(rule.consume_inputs)]);
            hasher.write_u64(rule.cooldown_ticks);
        }
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hasher.write_u64(entry.seq);
            hasher.write_u64(entry.tick);
            hasher.write_u32(entry.action.0);
            hasher.write_bytes(&[u8::from(entry.consumed)]);
        }
        hasher.write_u64(self.last_fired_tick.len() as u64);
        for (&id, &tick) in &self.last_fired_tick {
            hasher.write_u32(id.0);
            hasher.write_u64(tick);
        }
        hasher.write_u64(self.fired_markers.len() as u64);
        for &(id, seq) in &self.fired_markers {
            hasher.write_u32(id.0);
            hasher.write_u64(seq);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.max_history_len as u64);
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.rules.len() as u64);
        for (id, rule) in &self.rules {
            hasher.write_u32(id.0);
            hasher.write_u64(rule.steps.len() as u64);
            for step in &rule.steps {
                hasher.write_u32(step.action.0);
                hasher.write_u64(step.max_gap_ticks);
            }
            match rule.max_total_ticks {
                Some(t) => {
                    hasher.write_bool(true);
                    hasher.write_u64(t);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_u64(rule.max_intervening_actions as u64);
            hasher.write_i32(rule.priority);
            hasher.write_bool(rule.consume_inputs);
            hasher.write_u64(rule.cooldown_ticks);
        }
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hasher.write_u64(entry.seq);
            hasher.write_u64(entry.tick);
            hasher.write_u32(entry.action.0);
            hasher.write_bool(entry.consumed);
        }
        hasher.write_u64(self.last_fired_tick.len() as u64);
        for (&id, &tick) in &self.last_fired_tick {
            hasher.write_u32(id.0);
            hasher.write_u64(tick);
        }
        hasher.write_u64(self.fired_markers.len() as u64);
        for &(id, seq) in &self.fired_markers {
            hasher.write_u32(id.0);
            hasher.write_u64(seq);
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn evaluate_at_tick_append(&mut self, current_tick: u64, out: &mut Vec<ComboSequenceMatch>) {
        if self.rules.is_empty() {
            return;
        }
        self.scratch_rule_ids.clear();
        self.scratch_rule_ids.extend(self.rules.keys().copied());
        let rules = &self.rules;
        self.scratch_rule_ids.sort_unstable_by(|a, b| {
            let ra = &rules[a];
            let rb = &rules[b];
            rb.priority
                .cmp(&ra.priority)
                .then_with(|| rb.steps.len().cmp(&ra.steps.len()))
                .then_with(|| ra.id.cmp(&rb.id))
        });

        let mut unconsumed_dirty = true;
        for i in 0..self.scratch_rule_ids.len() {
            let rule_id = self.scratch_rule_ids[i];
            let Some(rule) = self.rules.get(&rule_id) else {
                continue;
            };
            if rule.steps.is_empty() {
                continue;
            }
            if let Some(&last_fired) = self.last_fired_tick.get(&rule.id)
                && rule.cooldown_ticks > 0
                && current_tick < last_fired.saturating_add(rule.cooldown_ticks)
            {
                continue;
            }

            if unconsumed_dirty {
                self.scratch_unconsumed.clear();
                for (idx, entry) in self.history.iter().enumerate() {
                    if !entry.consumed && entry.tick <= current_tick {
                        self.scratch_unconsumed.push(idx);
                    }
                }
                unconsumed_dirty = false;
            }

            let Some(intervening_count) = match_steps_ending_at_into(
                &self.history,
                &self.scratch_unconsumed,
                &rule.steps,
                rule.max_intervening_actions,
                &mut self.scratch_matched,
            ) else {
                continue;
            };

            let first_entry = self.history[self.scratch_matched[0]];
            let last_entry = self.history[self.scratch_matched[self.scratch_matched.len() - 1]];
            if let Some(max_total) = rule.max_total_ticks
                && last_entry.tick.saturating_sub(first_entry.tick) > max_total
            {
                continue;
            }
            let marker = (rule.id, last_entry.seq);
            match self.fired_markers.binary_search(&marker) {
                Ok(_) => continue,
                Err(ins) => self.fired_markers.insert(ins, marker),
            }

            if rule.consume_inputs {
                for &hist_idx in &self.scratch_matched {
                    self.history[hist_idx].consumed = true;
                }
                unconsumed_dirty = true;
            }
            if let Some(slot) = self.last_fired_tick.get_mut(&rule.id) {
                *slot = current_tick;
            } else {
                self.last_fired_tick.insert(rule.id, current_tick);
            }
            out.push(ComboSequenceMatch {
                combo_id: rule.id,
                start_tick: first_entry.tick,
                triggered_tick: last_entry.tick,
                step_count: rule.steps.len(),
                intervening_count,
                priority: rule.priority,
            });
        }
    }

}

fn match_steps_ending_at_tick_span(
    history: &[MatcherInputEntry],
    current_tick: u64,
    steps: &[ComboStep],
    max_intervening: usize,
) -> Option<(u64, u64)> {
    let step_count = steps.len();
    if step_count == 0 {
        return None;
    }

    let mut cursor = history.len();
    let mut last_idx = None;
    while cursor > 0 {
        cursor -= 1;
        let entry = history[cursor];
        if !entry.consumed && entry.tick <= current_tick {
            last_idx = Some(cursor);
            break;
        }
    }
    let last_hist_idx = last_idx?;
    let last_entry = history[last_hist_idx];
    if last_entry.action != steps[step_count - 1].action {
        return None;
    }

    let last_tick = last_entry.tick;
    let mut next_tick = last_tick;
    let mut first_tick = last_tick;
    let mut intervening = 0usize;

    for step_idx in (0..step_count - 1).rev() {
        let expected_action = steps[step_idx].action;
        let allowed_gap = steps[step_idx + 1].max_gap_ticks;

        let mut found_tick = None;
        let mut skipped_here = 0usize;
        while cursor > 0 {
            cursor -= 1;
            let candidate = history[cursor];
            if candidate.consumed || candidate.tick > current_tick {
                continue;
            }
            if candidate.tick > next_tick {
                return None;
            }
            if next_tick.saturating_sub(candidate.tick) > allowed_gap {
                return None;
            }
            if candidate.action == expected_action {
                found_tick = Some(candidate.tick);
                break;
            }
            skipped_here += 1;
            if intervening + skipped_here > max_intervening {
                return None;
            }
        }

        let matched_tick = found_tick?;
        intervening += skipped_here;
        next_tick = matched_tick;
        first_tick = matched_tick;
    }

    Some((first_tick, last_tick))
}

fn match_steps_ending_at_into(
    history: &[MatcherInputEntry],
    unconsumed: &[usize],
    steps: &[ComboStep],
    max_intervening: usize,
    out_matched: &mut Vec<usize>,
) -> Option<usize> {
    let step_count = steps.len();
    if step_count == 0 || unconsumed.len() < step_count {
        return None;
    }

    let last_pos = unconsumed.len() - 1;
    let last_hist_idx = unconsumed[last_pos];
    if history[last_hist_idx].action != steps[step_count - 1].action {
        return None;
    }

    out_matched.clear();
    out_matched.push(last_hist_idx);
    let mut cursor = last_pos;
    let mut intervening = 0usize;

    for step_idx in (0..step_count - 1).rev() {
        let expected_action = steps[step_idx].action;
        let allowed_gap = steps[step_idx + 1].max_gap_ticks;
        let next_tick = history[out_matched[out_matched.len() - 1]].tick;

        let mut found = None;
        let mut skipped_here = 0usize;
        while cursor > 0 {
            cursor -= 1;
            let candidate_idx = unconsumed[cursor];
            let candidate = history[candidate_idx];
            if candidate.tick > next_tick {
                return None;
            }
            if next_tick.saturating_sub(candidate.tick) > allowed_gap {
                return None;
            }
            if candidate.action == expected_action {
                found = Some(candidate_idx);
                break;
            }
            skipped_here += 1;
            if intervening + skipped_here > max_intervening {
                return None;
            }
        }

        let matched_idx = found?;
        intervening += skipped_here;
        out_matched.push(matched_idx);
    }

    out_matched.reverse();
    Some(intervening)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_matcher_strict_lenient_priority_cooldown_and_progress() {
        let light = ActionId::from_name("light");
        let heavy = ActionId::from_name("heavy");
        let special = ActionId::from_name("special");
        let noise = ActionId::from_name("step_noise");

        let finisher = ComboId::from_name("finisher_lhs");
        let short_combo = ComboId::from_name("short_lh");
        let lenient_combo = ComboId::from_name("lenient_ls");

        let mut matcher = ComboSequenceMatcher::new();
        matcher.register_rule(
            ComboMatcherRule::new(
                finisher,
                vec![
                    ComboStep::new(light, 0),
                    ComboStep::new(heavy, 6),
                    ComboStep::new(special, 8),
                ],
                200,
            )
            .with_max_total_ticks(12)
            .with_cooldown_ticks(10),
        );
        matcher.register_rule(
            ComboMatcherRule::from_actions(short_combo, vec![light, heavy], 6, 100)
                .with_consume_inputs(false),
        );
        matcher.register_rule(
            ComboMatcherRule::from_actions(lenient_combo, vec![light, special], 8, 50)
                .with_max_intervening_actions(1),
        );

        assert!(matcher.feed_action(light, 10).is_empty());
        let prog1 = matcher
            .progress(finisher, 12)
            .unwrap_or_else(|| panic!("expected progress after first step"));
        assert_eq!(prog1.matched_steps, 1);
        assert_eq!(prog1.total_steps, 3);
        assert_eq!(prog1.next_action, Some(heavy));
        assert_eq!(prog1.remaining_gap_ticks, 4);

        let m_short = matcher.feed_action(heavy, 15);
        assert_eq!(m_short.len(), 1);
        assert_eq!(m_short[0].combo_id, short_combo);

        let m_finisher = matcher.feed_action(special, 21);
        assert_eq!(m_finisher.len(), 1);
        assert_eq!(m_finisher[0].combo_id, finisher);
        assert_eq!(m_finisher[0].start_tick, 10);
        assert_eq!(m_finisher[0].triggered_tick, 21);
        assert_eq!(m_finisher[0].intervening_count, 0);

        assert!(matcher.feed_action(light, 24).is_empty());
        let _ = matcher.feed_action(heavy, 26);
        let cooldown_blocked = matcher.feed_action(special, 28);
        assert!(cooldown_blocked.iter().all(|m| m.combo_id != finisher));

        assert!(matcher.feed_action(light, 50).is_empty());
        assert!(matcher.feed_action(noise, 52).is_empty());
        let m_lenient = matcher.feed_action(special, 55);
        assert_eq!(m_lenient.len(), 1);
        assert_eq!(m_lenient[0].combo_id, lenient_combo);
        assert_eq!(m_lenient[0].intervening_count, 1);

        assert!(matcher.feed_action(light, 80).is_empty());
        assert!(matcher.feed_action(noise, 81).is_empty());
        assert!(matcher.feed_action(noise, 82).is_empty());
        assert!(matcher.feed_action(special, 83).is_empty());

        assert!(matcher.feed_action(light, 100).is_empty());
        assert!(matcher.progress(finisher, 107).is_none());
    }

    #[test]
    fn sequence_matcher_dual_run_determinism() {
        let run = || {
            let a = ActionId::from_name("a");
            let b = ActionId::from_name("b");
            let c = ActionId::from_name("c");
            let mut matcher = ComboSequenceMatcher::new();
            matcher.register_rule(
                ComboMatcherRule::from_actions(ComboId::from_name("abc"), vec![a, b, c], 5, 100)
                    .with_max_intervening_actions(1)
                    .with_max_total_ticks(9),
            );
            let mut all_matches = Vec::new();
            for (tick, act) in [(1, a), (3, b), (6, c), (20, a), (22, a), (24, b), (27, c)] {
                all_matches.extend(matcher.feed_action(act, tick));
            }
            (
                all_matches,
                matcher.state_hash_u64(),
                matcher.state_hash_blake3(),
            )
        };
        assert_eq!(run(), run());
    }
}
