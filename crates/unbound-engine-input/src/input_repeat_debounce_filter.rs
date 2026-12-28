use std::collections::BTreeMap;

use unbound_engine_core::Blake3Hasher;

pub const INPUT_REPEAT_DEBOUNCE_FILTER_HASH_DOMAIN: &str =
    "unbound.input.input_repeat_debounce_filter.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DigitalKeyId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SocdAxisId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SocdPolicy {
    #[default]
    Neutral,
    LastInputPriority,
    FirstInputPriority,
    PositivePriority,
}

impl SocdPolicy {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        let tag = match self {
            Self::Neutral => 1,
            Self::LastInputPriority => 2,
            Self::FirstInputPriority => 3,
            Self::PositivePriority => 4,
        };
        hasher.write_u32(tag);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebounceRepeatConfig {
    pub debounce_us: u32,
    pub repeat_initial_delay_us: u32,
    pub repeat_interval_us: u32,
    pub max_repeats_per_step: u16,
}

impl DebounceRepeatConfig {
    #[must_use]
    pub const fn new(
        debounce_us: u32,
        repeat_initial_delay_us: u32,
        repeat_interval_us: u32,
        max_repeats_per_step: u16,
    ) -> Self {
        Self {
            debounce_us,
            repeat_initial_delay_us,
            repeat_interval_us,
            max_repeats_per_step,
        }
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.debounce_us);
        hasher.write_u32(self.repeat_initial_delay_us);
        hasher.write_u32(self.repeat_interval_us);
        hasher.write_u32(u32::from(self.max_repeats_per_step));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct KeyStepEvent {
    pub pressed_edge: bool,
    pub released_edge: bool,
    pub is_held: bool,
    pub repeat_pulses: u16,
}

impl KeyStepEvent {
    #[must_use]
    pub const fn is_active(self) -> bool {
        self.pressed_edge || self.released_edge || self.is_held || self.repeat_pulses > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocdPairDef {
    pub axis_id: SocdAxisId,
    pub negative_key: DigitalKeyId,
    pub positive_key: DigitalKeyId,
    pub policy: SocdPolicy,
}

impl SocdPairDef {
    #[must_use]
    pub const fn new(
        axis_id: SocdAxisId,
        negative_key: DigitalKeyId,
        positive_key: DigitalKeyId,
        policy: SocdPolicy,
    ) -> Self {
        Self {
            axis_id,
            negative_key,
            positive_key,
            policy,
        }
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(u32::from(self.axis_id.0));
        hasher.write_u32(self.negative_key.0);
        hasher.write_u32(self.positive_key.0);
        self.policy.write_blake3(hasher);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct KeyRuntimeState {
    raw_pressed: bool,
    raw_changed_at_us: u64,
    stable_pressed: bool,
    stable_pressed_at_us: u64,
    stable_press_seq: u64,
    debounce_elapsed_us: u32,
    repeat_elapsed_us: u32,
    repeat_initial_fired: bool,
}

impl KeyRuntimeState {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.raw_pressed);
        hasher.write_u64(self.raw_changed_at_us);
        hasher.write_bool(self.stable_pressed);
        hasher.write_u64(self.stable_pressed_at_us);
        hasher.write_u64(self.stable_press_seq);
        hasher.write_u32(self.debounce_elapsed_us);
        hasher.write_u32(self.repeat_elapsed_us);
        hasher.write_bool(self.repeat_initial_fired);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputRepeatDebounceFilter {
    config: DebounceRepeatConfig,
    socd_pairs: BTreeMap<SocdAxisId, SocdPairDef>,
    keys: BTreeMap<DigitalKeyId, KeyRuntimeState>,
    next_press_seq: u64,
}

impl InputRepeatDebounceFilter {
    #[must_use]
    pub fn new(config: DebounceRepeatConfig) -> Self {
        Self {
            config,
            socd_pairs: BTreeMap::new(),
            keys: BTreeMap::new(),
            next_press_seq: 0,
        }
    }

    #[must_use]
    pub const fn config(&self) -> DebounceRepeatConfig {
        self.config
    }

    pub fn register_socd_pair(&mut self, pair: SocdPairDef) {
        self.socd_pairs.insert(pair.axis_id, pair);
    }

    pub fn unregister_socd_pair(&mut self, axis_id: SocdAxisId) -> Option<SocdPairDef> {
        self.socd_pairs.remove(&axis_id)
    }

    #[must_use]
    pub fn socd_pair(&self, axis_id: SocdAxisId) -> Option<SocdPairDef> {
        self.socd_pairs.get(&axis_id).copied()
    }

    #[must_use]
    pub fn socd_pair_count(&self) -> usize {
        self.socd_pairs.len()
    }

    pub fn set_raw_state(&mut self, key: DigitalKeyId, raw_pressed: bool, now_us: u64) {
        let entry = self.keys.entry(key).or_default();
        if entry.raw_pressed != raw_pressed {
            entry.raw_pressed = raw_pressed;
            entry.raw_changed_at_us = now_us;
            entry.debounce_elapsed_us = 0;
        }
    }

    pub fn advance(&mut self, dt_us: u32) -> BTreeMap<DigitalKeyId, KeyStepEvent> {
        let mut events = BTreeMap::new();
        let config = self.config;

        for (&key_id, state) in &mut self.keys {
            let mut event = KeyStepEvent::default();
            let mut repeat_dt_us = dt_us;

            if state.raw_pressed != state.stable_pressed {
                let needed_us = config.debounce_us.saturating_sub(state.debounce_elapsed_us);
                if dt_us >= needed_us {
                    let remaining_us = dt_us.saturating_sub(needed_us);
                    state.stable_pressed = state.raw_pressed;
                    state.debounce_elapsed_us = 0;
                    state.repeat_elapsed_us = 0;
                    state.repeat_initial_fired = false;

                    if state.stable_pressed {
                        self.next_press_seq = self.next_press_seq.saturating_add(1);
                        state.stable_pressed_at_us = state.raw_changed_at_us;
                        state.stable_press_seq = self.next_press_seq;
                        event.pressed_edge = true;
                        repeat_dt_us = remaining_us;
                    } else {
                        event.released_edge = true;
                        repeat_dt_us = 0;
                    }
                } else {
                    state.debounce_elapsed_us = state.debounce_elapsed_us.saturating_add(dt_us);
                }
            }

            event.is_held = state.stable_pressed;

            if state.stable_pressed {
                event.repeat_pulses = advance_repeat(state, config, repeat_dt_us);
            }

            if event.is_active() {
                events.insert(key_id, event);
            }
        }

        events
    }

    #[must_use]
    pub fn resolve_socd_axis(&self, axis_id: SocdAxisId) -> i8 {
        let Some(pair) = self.socd_pairs.get(&axis_id) else {
            return 0;
        };

        let neg_state = self.keys.get(&pair.negative_key);
        let pos_state = self.keys.get(&pair.positive_key);
        let neg_pressed = neg_state.is_some_and(|s| s.stable_pressed);
        let pos_pressed = pos_state.is_some_and(|s| s.stable_pressed);

        match (neg_pressed, pos_pressed) {
            (false, false) => 0,
            (true, false) => -1,
            (false, true) => 1,
            (true, true) => match pair.policy {
                SocdPolicy::Neutral => 0,
                SocdPolicy::PositivePriority => 1,
                SocdPolicy::LastInputPriority => {
                    let neg_ts = neg_state.map_or(0, |s| s.stable_pressed_at_us);
                    let pos_ts = pos_state.map_or(0, |s| s.stable_pressed_at_us);
                    match (pos_ts, pair.positive_key).cmp(&(neg_ts, pair.negative_key)) {
                        std::cmp::Ordering::Greater => 1,
                        std::cmp::Ordering::Less => -1,
                        std::cmp::Ordering::Equal => 0,
                    }
                }
                SocdPolicy::FirstInputPriority => {
                    let neg_ts = neg_state.map_or(0, |s| s.stable_pressed_at_us);
                    let pos_ts = pos_state.map_or(0, |s| s.stable_pressed_at_us);
                    match (pos_ts, pair.positive_key).cmp(&(neg_ts, pair.negative_key)) {
                        std::cmp::Ordering::Less => 1,
                        std::cmp::Ordering::Greater => -1,
                        std::cmp::Ordering::Equal => 0,
                    }
                }
            },
        }
    }

    #[must_use]
    pub fn is_stable_pressed(&self, key: DigitalKeyId) -> bool {
        self.keys.get(&key).is_some_and(|s| s.stable_pressed)
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(INPUT_REPEAT_DEBOUNCE_FILTER_HASH_DOMAIN);
        self.config.write_blake3(hasher);

        hasher.write_u64(self.socd_pairs.len() as u64);
        for &pair in self.socd_pairs.values() {
            pair.write_blake3(hasher);
        }

        hasher.write_u64(self.next_press_seq);
        hasher.write_u64(self.keys.len() as u64);
        for (&key_id, &state) in &self.keys {
            hasher.write_u32(key_id.0);
            state.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.keys.clear();
        self.next_press_seq = 0;
    }
}

fn advance_repeat(state: &mut KeyRuntimeState, config: DebounceRepeatConfig, dt_us: u32) -> u16 {
    if dt_us == 0 || config.repeat_interval_us == 0 || config.max_repeats_per_step == 0 {
        return 0;
    }

    let interval = u64::from(config.repeat_interval_us);
    let max_pulses = u64::from(config.max_repeats_per_step);
    let acc = u64::from(state.repeat_elapsed_us).saturating_add(u64::from(dt_us));

    if config.repeat_initial_delay_us == 0 {
        state.repeat_initial_fired = true;
        let raw_pulses = acc / interval;
        let rem = acc % interval;
        state.repeat_elapsed_us = u32::try_from(rem).unwrap_or(0);
        return u16::try_from(raw_pulses.min(max_pulses)).unwrap_or(config.max_repeats_per_step);
    }

    if !state.repeat_initial_fired {
        let initial_delay = u64::from(config.repeat_initial_delay_us);
        if acc < initial_delay {
            state.repeat_elapsed_us = u32::try_from(acc).unwrap_or(u32::MAX);
            return 0;
        }
        let after_initial = acc.saturating_sub(initial_delay);
        let raw_pulses = 1u64.saturating_add(after_initial / interval);
        let rem = after_initial % interval;
        state.repeat_initial_fired = true;
        state.repeat_elapsed_us = u32::try_from(rem).unwrap_or(0);
        return u16::try_from(raw_pulses.min(max_pulses)).unwrap_or(config.max_repeats_per_step);
    }

    let raw_pulses = acc / interval;
    let rem = acc % interval;
    state.repeat_elapsed_us = u32::try_from(rem).unwrap_or(0);
    u16::try_from(raw_pulses.min(max_pulses)).unwrap_or(config.max_repeats_per_step)
}
