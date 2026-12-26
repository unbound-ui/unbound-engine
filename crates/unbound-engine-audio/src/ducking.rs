use std::collections::BTreeMap;

use unbound_engine_core::Blake3Hasher;

use crate::backend::AudioError;
use crate::bus::AudioBus;
use crate::command::{DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ};

pub const MAX_DUCKING_TIME_SECS: f32 = 30.0;

const DUCKING_CODEC_MAGIC: [u8; 4] = *b"UADK";
const DUCKING_CODEC_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BusDuckingPreset {
    VoiceOverBgm,
    ExplosionOverBgm,
    CriticalCueOverBgm,
}

impl BusDuckingPreset {
    pub const ALL: [Self; 3] = [
        Self::VoiceOverBgm,
        Self::ExplosionOverBgm,
        Self::CriticalCueOverBgm,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VoiceOverBgm => "voice_over_bgm",
            Self::ExplosionOverBgm => "explosion_over_bgm",
            Self::CriticalCueOverBgm => "critical_cue_over_bgm",
        }
    }

    #[must_use]
    pub fn build(self) -> BusDuckingRule {
        match self {
            Self::VoiceOverBgm => BusDuckingRule {
                name: self.name().to_owned(),
                trigger_bus: AudioBus::PlayerCritical,
                trigger_cue_prefix: Some("vo_".to_owned()),
                target_bus: AudioBus::BgmAmbience,
                duck_gain: 0.30,
                duck_lowpass_hz: None,
                attack_secs: 0.06,
                hold_secs: 0.35,
                release_secs: 0.45,
                enabled: true,
            },
            Self::ExplosionOverBgm => BusDuckingRule {
                name: self.name().to_owned(),
                trigger_bus: AudioBus::WorldSfx,
                trigger_cue_prefix: Some("explosion_".to_owned()),
                target_bus: AudioBus::BgmAmbience,
                duck_gain: 0.20,
                duck_lowpass_hz: Some(1_800.0),
                attack_secs: 0.02,
                hold_secs: 0.25,
                release_secs: 0.65,
                enabled: true,
            },
            Self::CriticalCueOverBgm => BusDuckingRule {
                name: self.name().to_owned(),
                trigger_bus: AudioBus::PlayerCritical,
                trigger_cue_prefix: None,
                target_bus: AudioBus::BgmAmbience,
                duck_gain: 0.45,
                duck_lowpass_hz: None,
                attack_secs: 0.05,
                hold_secs: 0.25,
                release_secs: 0.40,
                enabled: true,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BusDuckingRule {
    pub name: String,
    pub trigger_bus: AudioBus,
    pub trigger_cue_prefix: Option<String>,
    pub target_bus: AudioBus,
    pub duck_gain: f32,
    pub duck_lowpass_hz: Option<f32>,
    pub attack_secs: f32,
    pub hold_secs: f32,
    pub release_secs: f32,
    pub enabled: bool,
}

impl BusDuckingRule {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        trigger_bus: AudioBus,
        target_bus: AudioBus,
        duck_gain: f32,
        attack_secs: f32,
        hold_secs: f32,
        release_secs: f32,
    ) -> Self {
        Self {
            name: name.into(),
            trigger_bus,
            trigger_cue_prefix: None,
            target_bus,
            duck_gain,
            duck_lowpass_hz: None,
            attack_secs,
            hold_secs,
            release_secs,
            enabled: true,
        }
    }

    #[must_use]
    pub fn from_preset(preset: BusDuckingPreset) -> Self {
        preset.build()
    }

    #[must_use]
    pub fn with_cue_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.trigger_cue_prefix = Some(prefix.into());
        self
    }

    #[must_use]
    pub const fn with_lowpass_hz(mut self, cutoff_hz: f32) -> Self {
        self.duck_lowpass_hz = Some(cutoff_hz);
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.name.trim().is_empty()
            || !self.duck_gain.is_finite()
            || !(0.0..=1.0).contains(&self.duck_gain)
            || !self.attack_secs.is_finite()
            || !(0.0..=MAX_DUCKING_TIME_SECS).contains(&self.attack_secs)
            || !self.hold_secs.is_finite()
            || !(0.0..=MAX_DUCKING_TIME_SECS).contains(&self.hold_secs)
            || !self.release_secs.is_finite()
            || !(0.0..=MAX_DUCKING_TIME_SECS).contains(&self.release_secs)
            || self.duck_lowpass_hz.is_some_and(|hz| {
                !hz.is_finite() || !(MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&hz)
            })
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let duck_gain = if self.duck_gain.is_nan() || self.duck_gain == f32::INFINITY {
            1.0
        } else if self.duck_gain == f32::NEG_INFINITY {
            0.0
        } else {
            self.duck_gain.clamp(0.0, 1.0)
        };
        let duck_lowpass_hz = self.duck_lowpass_hz.map(|hz| {
            if hz.is_finite() {
                hz.clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
            } else {
                DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
            }
        });
        Self {
            name: self.name,
            trigger_bus: self.trigger_bus,
            trigger_cue_prefix: self.trigger_cue_prefix.filter(|p| !p.is_empty()),
            target_bus: self.target_bus,
            duck_gain,
            duck_lowpass_hz,
            attack_secs: sanitize_ducking_time(self.attack_secs),
            hold_secs: sanitize_ducking_time(self.hold_secs),
            release_secs: sanitize_ducking_time(self.release_secs),
            enabled: self.enabled,
        }
    }

    #[must_use]
    pub fn matches_trigger(&self, bus: AudioBus, cue_id: &str) -> bool {
        if !self.enabled || self.trigger_bus != bus {
            return false;
        }
        match &self.trigger_cue_prefix {
            Some(prefix) => cue_id.starts_with(prefix.as_str()),
            None => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BusDuckingEnvelopeState {
    pub amount: f32,
    pub remaining_hold_secs: f32,
}

impl Default for BusDuckingEnvelopeState {
    fn default() -> Self {
        Self {
            amount: 0.0,
            remaining_hold_secs: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BusDuckingBusState {
    pub gain_multiplier: f32,
    pub lowpass_cutoff_hz: f32,
    pub is_ducked: bool,
}

impl Default for BusDuckingBusState {
    fn default() -> Self {
        Self {
            gain_multiplier: 1.0,
            lowpass_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            is_ducked: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BusDuckingController {
    rules: BTreeMap<String, BusDuckingRule>,
    envelopes: BTreeMap<String, BusDuckingEnvelopeState>,
    current_by_bus: [BusDuckingBusState; 4],
    current: BTreeMap<AudioBus, BusDuckingBusState>,
}

impl Default for BusDuckingController {
    fn default() -> Self {
        Self::new()
    }
}

impl BusDuckingController {
    #[must_use]
    pub fn new() -> Self {
        let mut current = BTreeMap::new();
        for bus in AudioBus::ALL {
            current.insert(bus, BusDuckingBusState::default());
        }
        Self {
            rules: BTreeMap::new(),
            envelopes: BTreeMap::new(),
            current_by_bus: [BusDuckingBusState::default(); 4],
            current,
        }
    }

    pub fn register_rule(&mut self, rule: BusDuckingRule) -> bool {
        if rule.name.trim().is_empty() {
            return false;
        }
        let clean = rule.sanitized();
        let name = clean.name.clone();
        self.rules.insert(name.clone(), clean);
        self.envelopes.entry(name).or_default();
        self.recompute_bus_states();
        true
    }

    pub fn register_preset(&mut self, preset: BusDuckingPreset) -> bool {
        self.register_rule(preset.build())
    }

    pub fn register_standard_presets(&mut self) {
        for preset in BusDuckingPreset::ALL {
            let _ = self.register_preset(preset);
        }
    }

    pub fn remove_rule(&mut self, name: &str) -> bool {
        let existed = self.rules.remove(name).is_some();
        self.envelopes.remove(name);
        if existed {
            self.recompute_bus_states();
        }
        existed
    }

    #[must_use]
    pub fn rule(&self, name: &str) -> Option<&BusDuckingRule> {
        self.rules.get(name)
    }

    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn rule_names(&self) -> Vec<&str> {
        self.rules.keys().map(String::as_str).collect()
    }

    pub fn trigger_rule(&mut self, name: &str, hold_override_secs: Option<f32>) -> bool {
        let Some(rule) = self.rules.get(name) else {
            return false;
        };
        if !rule.enabled {
            return false;
        }
        let hold_secs = match hold_override_secs {
            Some(override_secs) => sanitize_ducking_time(override_secs),
            None => rule.hold_secs,
        };
        let instant_attack = rule.attack_secs <= 1e-6;
        let env = if let Some(existing) = self.envelopes.get_mut(name) {
            existing
        } else {
            self.envelopes.entry(name.to_owned()).or_default()
        };
        env.remaining_hold_secs = env.remaining_hold_secs.max(hold_secs);
        if instant_attack {
            env.amount = 1.0;
        }
        self.recompute_bus_states();
        true
    }

    pub fn trigger_for_playback(&mut self, bus: AudioBus, cue_id: &str) -> usize {
        let mut matched_count = 0usize;
        for (name, rule) in &self.rules {
            if !rule.matches_trigger(bus, cue_id) {
                continue;
            }
            matched_count += 1;
            let env = if let Some(existing) = self.envelopes.get_mut(name.as_str()) {
                existing
            } else {
                self.envelopes.entry(name.clone()).or_default()
            };
            env.remaining_hold_secs = env.remaining_hold_secs.max(rule.hold_secs);
            if rule.attack_secs <= 1e-6 {
                env.amount = 1.0;
            }
        }
        if matched_count > 0 {
            self.recompute_bus_states();
        }
        matched_count
    }

    pub fn step(&mut self, dt_secs: f32) -> &BTreeMap<AudioBus, BusDuckingBusState> {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return &self.current;
        }
        let clean_dt = dt_secs.clamp(0.0, 10.0);

        for (name, rule) in &self.rules {
            let env = if let Some(existing) = self.envelopes.get_mut(name.as_str()) {
                existing
            } else {
                self.envelopes.entry(name.clone()).or_default()
            };
            if !rule.enabled {
                env.amount = 0.0;
                env.remaining_hold_secs = 0.0;
                continue;
            }

            if env.remaining_hold_secs > 0.0 {
                if rule.attack_secs <= 1e-6 {
                    env.amount = 1.0;
                } else {
                    env.amount = (env.amount + clean_dt / rule.attack_secs).clamp(0.0, 1.0);
                }
                env.remaining_hold_secs = (env.remaining_hold_secs - clean_dt).max(0.0);
            } else if env.amount > 0.0 {
                if rule.release_secs <= 1e-6 {
                    env.amount = 0.0;
                } else {
                    env.amount = (env.amount - clean_dt / rule.release_secs).clamp(0.0, 1.0);
                }
            }
        }

        self.recompute_bus_states();
        &self.current
    }

    #[must_use]
    pub const fn bus_state(&self, bus: AudioBus) -> BusDuckingBusState {
        self.current_by_bus[bus.priority() as usize]
    }

    #[must_use]
    pub const fn bus_states(&self) -> &[BusDuckingBusState; 4] {
        &self.current_by_bus
    }

    #[must_use]
    pub const fn current_states(&self) -> &BTreeMap<AudioBus, BusDuckingBusState> {
        &self.current
    }

    #[must_use]
    pub fn envelope_state(&self, name: &str) -> Option<BusDuckingEnvelopeState> {
        self.envelopes.get(name).copied()
    }

    #[must_use]
    pub fn is_ducking_active(&self) -> bool {
        self.envelopes
            .values()
            .any(|env| env.amount > 1e-5 || env.remaining_hold_secs > 1e-5)
    }

    pub fn clear_runtime(&mut self) {
        for env in self.envelopes.values_mut() {
            *env = BusDuckingEnvelopeState::default();
        }
        self.recompute_bus_states();
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        hash_u64(&mut h, self.rules.len() as u64);
        for (name, rule) in &self.rules {
            hash_str(&mut h, name);
            hash_u8(&mut h, rule.trigger_bus.priority());
            match &rule.trigger_cue_prefix {
                Some(prefix) => {
                    hash_u8(&mut h, 1);
                    hash_str(&mut h, prefix);
                }
                None => hash_u8(&mut h, 0),
            }
            hash_u8(&mut h, rule.target_bus.priority());
            hash_f32(&mut h, rule.duck_gain);
            match rule.duck_lowpass_hz {
                Some(hz) => {
                    hash_u8(&mut h, 1);
                    hash_f32(&mut h, hz);
                }
                None => hash_u8(&mut h, 0),
            }
            hash_f32(&mut h, rule.attack_secs);
            hash_f32(&mut h, rule.hold_secs);
            hash_f32(&mut h, rule.release_secs);
            hash_u8(&mut h, u8::from(rule.enabled));
        }

        hash_u64(&mut h, self.envelopes.len() as u64);
        for (name, env) in &self.envelopes {
            hash_str(&mut h, name);
            hash_f32(&mut h, env.amount);
            hash_f32(&mut h, env.remaining_hold_secs);
        }

        for bus in AudioBus::ALL {
            let st = self.bus_state(bus);
            hash_u8(&mut h, bus.priority());
            hash_f32(&mut h, st.gain_multiplier);
            hash_f32(&mut h, st.lowpass_cutoff_hz);
            hash_u8(&mut h, u8::from(st.is_ducked));
        }
        h
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.encode_deterministic_bytes());
        hasher.finalize()
    }

    #[must_use]
    pub fn encode_deterministic_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&DUCKING_CODEC_MAGIC);
        buf.extend_from_slice(&DUCKING_CODEC_VERSION.to_le_bytes());
        self.write_deterministic(&mut buf);
        buf
    }

    pub fn decode_deterministic_bytes(bytes: &[u8]) -> Result<Self, AudioError> {
        let mut cursor = bytes;
        let magic = read_bytes::<4>(&mut cursor)?;
        if magic != DUCKING_CODEC_MAGIC {
            return Err(AudioError::InvalidSnapshot {
                reason: "invalid bus ducking snapshot magic".to_owned(),
            });
        }
        let version = read_u16(&mut cursor)?;
        if version != DUCKING_CODEC_VERSION {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("unsupported bus ducking snapshot version {version}"),
            });
        }
        let decoded = Self::read_deterministic(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(AudioError::InvalidSnapshot {
                reason: "trailing bytes in bus ducking snapshot".to_owned(),
            });
        }
        Ok(decoded)
    }

    pub(crate) fn write_deterministic(&self, buf: &mut Vec<u8>) {
        write_u32(buf, self.rules.len() as u32);
        for (name, rule) in &self.rules {
            write_str(buf, name);
            buf.push(bus_to_wire(rule.trigger_bus));
            match &rule.trigger_cue_prefix {
                Some(prefix) => {
                    buf.push(1);
                    write_str(buf, prefix);
                }
                None => buf.push(0),
            }
            buf.push(bus_to_wire(rule.target_bus));
            write_f32(buf, rule.duck_gain);
            match rule.duck_lowpass_hz {
                Some(hz) => {
                    buf.push(1);
                    write_f32(buf, hz);
                }
                None => buf.push(0),
            }
            write_f32(buf, rule.attack_secs);
            write_f32(buf, rule.hold_secs);
            write_f32(buf, rule.release_secs);
            buf.push(u8::from(rule.enabled));
        }

        write_u32(buf, self.envelopes.len() as u32);
        for (name, env) in &self.envelopes {
            write_str(buf, name);
            write_f32(buf, env.amount);
            write_f32(buf, env.remaining_hold_secs);
        }
    }

    pub(crate) fn read_deterministic(cursor: &mut &[u8]) -> Result<Self, AudioError> {
        let mut controller = Self::new();
        let rule_count = read_u32(cursor)? as usize;
        if rule_count > 4_096 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("ducking rule count {rule_count} exceeds limit"),
            });
        }
        for _ in 0..rule_count {
            let name = read_str(cursor)?;
            let trigger_bus = wire_to_bus(read_u8(cursor)?)?;
            let trigger_cue_prefix = match read_u8(cursor)? {
                0 => None,
                1 => Some(read_str(cursor)?),
                other => {
                    return Err(AudioError::InvalidSnapshot {
                        reason: format!("invalid option tag {other} for ducking cue prefix"),
                    });
                }
            };
            let target_bus = wire_to_bus(read_u8(cursor)?)?;
            let duck_gain = read_f32(cursor)?;
            let duck_lowpass_hz = match read_u8(cursor)? {
                0 => None,
                1 => Some(read_f32(cursor)?),
                other => {
                    return Err(AudioError::InvalidSnapshot {
                        reason: format!("invalid option tag {other} for ducking lowpass"),
                    });
                }
            };
            let attack_secs = read_f32(cursor)?;
            let hold_secs = read_f32(cursor)?;
            let release_secs = read_f32(cursor)?;
            let enabled = read_u8(cursor)? != 0;
            let rule = BusDuckingRule {
                name: name.clone(),
                trigger_bus,
                trigger_cue_prefix,
                target_bus,
                duck_gain,
                duck_lowpass_hz,
                attack_secs,
                hold_secs,
                release_secs,
                enabled,
            }
            .sanitized();
            if !rule.name.trim().is_empty() {
                controller.rules.insert(name, rule);
            }
        }

        let env_count = read_u32(cursor)? as usize;
        if env_count > 4_096 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("ducking envelope count {env_count} exceeds limit"),
            });
        }
        for _ in 0..env_count {
            let name = read_str(cursor)?;
            let amount = read_f32(cursor)?;
            let remaining_hold_secs = read_f32(cursor)?;
            if controller.rules.contains_key(&name) {
                controller.envelopes.insert(
                    name,
                    BusDuckingEnvelopeState {
                        amount: if amount.is_finite() {
                            amount.clamp(0.0, 1.0)
                        } else {
                            0.0
                        },
                        remaining_hold_secs: sanitize_ducking_time(remaining_hold_secs),
                    },
                );
            }
        }
        for name in controller.rules.keys() {
            controller.envelopes.entry(name.clone()).or_default();
        }
        controller.recompute_bus_states();
        Ok(controller)
    }

    fn recompute_bus_states(&mut self) {
        let mut next = [BusDuckingBusState::default(); 4];
        for (name, rule) in &self.rules {
            if !rule.enabled {
                continue;
            }
            let Some(env) = self.envelopes.get(name.as_str()) else {
                continue;
            };
            let amt = env.amount.clamp(0.0, 1.0);
            if amt <= 1e-5 {
                continue;
            }
            let state = &mut next[rule.target_bus.priority() as usize];
            state.is_ducked = true;
            let rule_gain = (1.0 - (1.0 - rule.duck_gain) * amt).clamp(0.0, 1.0);
            state.gain_multiplier = state.gain_multiplier.min(rule_gain);

            if let Some(target_lpf) = rule.duck_lowpass_hz {
                let clean_target = target_lpf.clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ);
                let ratio = (clean_target / DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ).clamp(1e-4, 1.0);
                let blended_lpf = (DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ * ratio.powf(amt))
                    .clamp(clean_target, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ);
                state.lowpass_cutoff_hz = state.lowpass_cutoff_hz.min(blended_lpf);
            }
        }

        self.current_by_bus = next;
        for bus in AudioBus::ALL {
            let state = next[bus.priority() as usize];
            if let Some(slot) = self.current.get_mut(&bus) {
                *slot = state;
            } else {
                self.current.insert(bus, state);
            }
        }
    }
}

fn sanitize_ducking_time(secs: f32) -> f32 {
    if secs.is_finite() && secs > 0.0 {
        secs.clamp(0.0, MAX_DUCKING_TIME_SECS)
    } else {
        0.0
    }
}

fn bus_to_wire(bus: AudioBus) -> u8 {
    bus.priority()
}

fn wire_to_bus(wire: u8) -> Result<AudioBus, AudioError> {
    match wire {
        0 => Ok(AudioBus::BgmAmbience),
        1 => Ok(AudioBus::WorldSfx),
        2 => Ok(AudioBus::PlayerCritical),
        3 => Ok(AudioBus::Ui),
        other => Err(AudioError::InvalidSnapshot {
            reason: format!("invalid audio bus tag {other}"),
        }),
    }
}

fn write_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn write_f32(buf: &mut Vec<u8>, value: f32) {
    let bits = if !value.is_finite() {
        0x7fc0_0000_u32
    } else if value == 0.0 {
        0_u32
    } else {
        value.to_bits()
    };
    buf.extend_from_slice(&bits.to_le_bytes());
}

fn write_str(buf: &mut Vec<u8>, text: &str) {
    write_u32(buf, text.len() as u32);
    buf.extend_from_slice(text.as_bytes());
}

fn read_bytes<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], AudioError> {
    if cursor.len() < N {
        return Err(AudioError::InvalidSnapshot {
            reason: "unexpected end of bus ducking snapshot".to_owned(),
        });
    }
    let mut out = [0_u8; N];
    out.copy_from_slice(&cursor[..N]);
    *cursor = &cursor[N..];
    Ok(out)
}

fn read_u8(cursor: &mut &[u8]) -> Result<u8, AudioError> {
    Ok(read_bytes::<1>(cursor)?[0])
}

fn read_u16(cursor: &mut &[u8]) -> Result<u16, AudioError> {
    Ok(u16::from_le_bytes(read_bytes::<2>(cursor)?))
}

fn read_u32(cursor: &mut &[u8]) -> Result<u32, AudioError> {
    Ok(u32::from_le_bytes(read_bytes::<4>(cursor)?))
}

fn read_f32(cursor: &mut &[u8]) -> Result<f32, AudioError> {
    Ok(f32::from_bits(read_u32(cursor)?))
}

fn read_str(cursor: &mut &[u8]) -> Result<String, AudioError> {
    let len = read_u32(cursor)? as usize;
    if len > 65_536 || cursor.len() < len {
        return Err(AudioError::InvalidSnapshot {
            reason: "invalid string length in bus ducking snapshot".to_owned(),
        });
    }
    let slice = &cursor[..len];
    *cursor = &cursor[len..];
    String::from_utf8(slice.to_vec()).map_err(|_| AudioError::InvalidSnapshot {
        reason: "invalid utf-8 string in bus ducking snapshot".to_owned(),
    })
}

fn hash_bytes(state: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *state ^= u64::from(byte);
        *state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn hash_u8(state: &mut u64, value: u8) {
    hash_bytes(state, &[value]);
}

fn hash_u32(state: &mut u64, value: u32) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_u64(state: &mut u64, value: u64) {
    hash_bytes(state, &value.to_le_bytes());
}

fn hash_str(state: &mut u64, text: &str) {
    hash_u64(state, text.len() as u64);
    hash_bytes(state, text.as_bytes());
}

fn hash_f32(state: &mut u64, value: f32) {
    let bits = if !value.is_finite() {
        0x7fc0_0000_u32
    } else if value == 0.0 {
        0_u32
    } else {
        value.to_bits()
    };
    hash_u32(state, bits);
}
