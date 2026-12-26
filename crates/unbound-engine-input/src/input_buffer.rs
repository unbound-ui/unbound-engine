use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::types::{ActionId, ActionSnapshot, ActionValue};

pub const DEFAULT_INPUT_BUFFER_CAPACITY: usize = 64;
pub const DEFAULT_INPUT_BUFFER_WINDOW: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferedInput {
    pub seq: u64,
    pub action: ActionId,
    pub pressed_tick: u64,
    pub expires_at_tick: u64,
    pub consumed: bool,
}

impl BufferedInput {
    #[must_use]
    pub const fn is_active_at(&self, current_tick: u64) -> bool {
        !self.consumed && current_tick >= self.pressed_tick && current_tick <= self.expires_at_tick
    }

    #[must_use]
    pub const fn remaining_ticks(&self, current_tick: u64) -> Option<u64> {
        if self.is_active_at(current_tick) {
            Some(self.expires_at_tick - current_tick)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputBuffer {
    entries: Vec<BufferedInput>,
    default_window_ticks: u64,
    per_action_windows: BTreeMap<ActionId, u64>,
    max_capacity: usize,
    next_seq: u64,
}

impl Default for InputBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl InputBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(DEFAULT_INPUT_BUFFER_WINDOW, DEFAULT_INPUT_BUFFER_CAPACITY)
    }

    #[must_use]
    pub fn with_window(default_window_ticks: u64) -> Self {
        Self::with_config(default_window_ticks, DEFAULT_INPUT_BUFFER_CAPACITY)
    }

    #[must_use]
    pub fn with_config(default_window_ticks: u64, max_capacity: usize) -> Self {
        Self {
            entries: Vec::new(),
            default_window_ticks,
            per_action_windows: BTreeMap::new(),
            max_capacity: max_capacity.max(1),
            next_seq: 0,
        }
    }

    #[must_use]
    pub const fn default_window_ticks(&self) -> u64 {
        self.default_window_ticks
    }

    pub fn set_default_window_ticks(&mut self, window_ticks: u64) {
        self.default_window_ticks = window_ticks;
    }

    #[must_use]
    pub const fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    pub fn set_action_window(&mut self, action: ActionId, window_ticks: u64) {
        self.per_action_windows.insert(action, window_ticks);
    }

    pub fn clear_action_window(&mut self, action: ActionId) -> bool {
        self.per_action_windows.remove(&action).is_some()
    }

    #[must_use]
    pub fn effective_window_ticks(&self, action: ActionId) -> u64 {
        self.per_action_windows
            .get(&action)
            .copied()
            .unwrap_or(self.default_window_ticks)
    }

    pub fn record(&mut self, action: ActionId, current_tick: u64) -> BufferedInput {
        let window = self.effective_window_ticks(action);
        self.record_with_window(action, current_tick, window)
    }

    pub fn record_with_window(
        &mut self,
        action: ActionId,
        current_tick: u64,
        window_ticks: u64,
    ) -> BufferedInput {
        let entry = BufferedInput {
            seq: self.next_seq,
            action,
            pressed_tick: current_tick,
            expires_at_tick: current_tick.saturating_add(window_ticks),
            consumed: false,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.push(entry);
        if self.entries.len() > self.max_capacity {
            let excess = self.entries.len() - self.max_capacity;
            self.entries.drain(0..excess);
        }
        entry
    }

    pub fn record_snapshot(&mut self, snapshot: &ActionSnapshot) -> usize {
        let mut recorded = 0usize;
        for (&action, value) in &snapshot.actions {
            if let ActionValue::Digital(state) = value
                && state.just_pressed
            {
                let _ = self.record(action, snapshot.tick);
                recorded += 1;
            }
        }
        recorded
    }

    #[must_use]
    pub fn is_buffered(&self, action: ActionId, current_tick: u64) -> bool {
        self.peek(action, current_tick).is_some()
    }

    #[must_use]
    pub fn peek(&self, action: ActionId, current_tick: u64) -> Option<BufferedInput> {
        self.entries
            .iter()
            .copied()
            .find(|entry| entry.action == action && entry.is_active_at(current_tick))
    }

    #[must_use]
    pub fn remaining_ticks(&self, action: ActionId, current_tick: u64) -> Option<u64> {
        self.peek(action, current_tick)
            .and_then(|entry| entry.remaining_ticks(current_tick))
    }

    pub fn consume(&mut self, action: ActionId, current_tick: u64) -> Option<BufferedInput> {
        for entry in &mut self.entries {
            if entry.action == action && entry.is_active_at(current_tick) {
                entry.consumed = true;
                return Some(*entry);
            }
        }
        None
    }

    pub fn consume_any(
        &mut self,
        prioritized_actions: &[ActionId],
        current_tick: u64,
    ) -> Option<BufferedInput> {
        for &action in prioritized_actions {
            if let Some(consumed) = self.consume(action, current_tick) {
                return Some(consumed);
            }
        }
        None
    }

    pub fn consume_oldest_matching(
        &mut self,
        actions: &[ActionId],
        current_tick: u64,
    ) -> Option<BufferedInput> {
        for entry in &mut self.entries {
            if entry.is_active_at(current_tick) && actions.contains(&entry.action) {
                entry.consumed = true;
                return Some(*entry);
            }
        }
        None
    }

    pub fn prune_expired(&mut self, current_tick: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|entry| !entry.consumed && current_tick <= entry.expires_at_tick);
        before.saturating_sub(self.entries.len())
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn reset_for_pie(&mut self) {
        self.entries.clear();
        self.next_seq = 0;
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn active_count(&self, current_tick: u64) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.is_active_at(current_tick))
            .count()
    }

    #[must_use]
    pub fn entries(&self) -> &[BufferedInput] {
        &self.entries
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.default_window_ticks);
        hasher.write_u64(self.max_capacity as u64);
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.per_action_windows.len() as u64);
        for (&action, &window) in &self.per_action_windows {
            hasher.write_u32(action.0);
            hasher.write_u64(window);
        }
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            hasher.write_u64(entry.seq);
            hasher.write_u32(entry.action.0);
            hasher.write_u64(entry.pressed_tick);
            hasher.write_u64(entry.expires_at_tick);
            hasher.write_bytes(&[u8::from(entry.consumed)]);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.default_window_ticks);
        hasher.write_u64(self.max_capacity as u64);
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.per_action_windows.len() as u64);
        for (&action, &window) in &self.per_action_windows {
            hasher.write_u32(action.0);
            hasher.write_u64(window);
        }
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            hasher.write_u64(entry.seq);
            hasher.write_u32(entry.action.0);
            hasher.write_u64(entry.pressed_tick);
            hasher.write_u64(entry.expires_at_tick);
            hasher.write_bool(entry.consumed);
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DigitalState, InputSourceKind};

    #[test]
    fn tick_window_hit_boundary_and_expiration() {
        let jump = ActionId::from_name("jump");
        let mut buffer = InputBuffer::with_window(6);

        let recorded = buffer.record(jump, 100);
        assert_eq!(recorded.pressed_tick, 100);
        assert_eq!(recorded.expires_at_tick, 106);

        assert!(!buffer.is_buffered(jump, 99));
        assert_eq!(buffer.remaining_ticks(jump, 99), None);
        assert!(buffer.is_buffered(jump, 100));
        assert_eq!(buffer.remaining_ticks(jump, 100), Some(6));
        assert!(buffer.is_buffered(jump, 106));
        assert_eq!(buffer.remaining_ticks(jump, 106), Some(0));
        assert!(!buffer.is_buffered(jump, 107));
        assert_eq!(buffer.remaining_ticks(jump, 107), None);

        let hit = buffer.consume(jump, 106);
        assert!(hit.is_some());
        assert_eq!(buffer.consume(jump, 106), None);

        let _ = buffer.record(jump, 200);
        assert_eq!(buffer.consume(jump, 207), None);
        assert_eq!(buffer.prune_expired(207), 2);
        assert!(buffer.is_empty());
    }

    #[test]
    fn fifo_multi_press_and_per_action_window_override() {
        let attack = ActionId::from_name("attack");
        let parry = ActionId::from_name("parry");
        let mut buffer = InputBuffer::with_window(8);
        buffer.set_action_window(parry, 3);

        let first = buffer.record(attack, 10);
        let second = buffer.record(attack, 12);
        let _ = buffer.record(parry, 10);

        assert!(buffer.is_buffered(parry, 13));
        assert!(!buffer.is_buffered(parry, 14));
        assert!(buffer.is_buffered(attack, 18));

        let c1 = buffer.consume(attack, 15);
        let c2 = buffer.consume(attack, 15);
        assert_eq!(c1.map(|e| e.seq), Some(first.seq));
        assert_eq!(c2.map(|e| e.seq), Some(second.seq));
        assert_eq!(buffer.consume(attack, 15), None);
    }

    #[test]
    fn priority_consume_any_vs_oldest_matching_and_capacity() {
        let dodge = ActionId::from_name("dodge");
        let jump = ActionId::from_name("jump");
        let mut buffer = InputBuffer::with_config(10, 3);

        let e0 = buffer.record(jump, 20);
        let e1 = buffer.record(dodge, 21);
        let _e2 = buffer.record(jump, 22);
        let _e3 = buffer.record(dodge, 23);
        assert_eq!(buffer.len(), 3);
        assert_eq!(buffer.entries()[0].seq, e1.seq);
        assert_ne!(buffer.entries()[0].seq, e0.seq);

        let prioritized = buffer.consume_any(&[jump, dodge], 24);
        assert_eq!(prioritized.map(|e| e.action), Some(jump));

        let oldest = buffer.consume_oldest_matching(&[jump, dodge], 24);
        assert_eq!(oldest.map(|e| e.seq), Some(e1.seq));
    }

    #[test]
    fn dual_run_determinism_via_snapshots() {
        let run = || {
            let jump = ActionId::from_name("jump");
            let dash = ActionId::from_name("dash");
            let mut buffer = InputBuffer::with_window(5);
            buffer.set_action_window(dash, 3);

            let mut snap1 = ActionSnapshot::new(10, InputSourceKind::KeyboardMouse);
            snap1.set(
                jump,
                ActionValue::Digital(DigitalState {
                    pressed: true,
                    just_pressed: true,
                    just_released: false,
                }),
            );
            snap1.set(
                dash,
                ActionValue::Digital(DigitalState {
                    pressed: true,
                    just_pressed: true,
                    just_released: false,
                }),
            );
            let _ = buffer.record_snapshot(&snap1);

            let consumed_dash = buffer.consume(dash, 13);
            let expired_dash = buffer.consume(dash, 14);
            let consumed_jump = buffer.consume(jump, 15);
            let pruned = buffer.prune_expired(16);

            (
                consumed_dash,
                expired_dash,
                consumed_jump,
                pruned,
                buffer.state_hash_u64(),
                buffer.state_hash_blake3(),
            )
        };

        assert_eq!(run(), run());
    }
}
