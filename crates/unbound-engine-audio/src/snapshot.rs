use std::collections::{BTreeMap, BTreeSet};

use crate::backend::AudioError;
use crate::bus::AudioBus;
use crate::command::{DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ};

pub const MAX_SNAPSHOT_TRANSITION_SECS: f32 = 60.0;

const SNAPSHOT_CODEC_MAGIC: [u8; 4] = *b"UASN";
const SNAPSHOT_CODEC_VERSION: u16 = 1;

pub type MixerSnapshot = AudioBusSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MixerSnapshotPreset {
    Gameplay,
    Pause,
    Cutscene,
    Underwater,
}

impl MixerSnapshotPreset {
    pub const ALL: [Self; 4] = [
        Self::Gameplay,
        Self::Pause,
        Self::Cutscene,
        Self::Underwater,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gameplay => "gameplay",
            Self::Pause => "pause",
            Self::Cutscene => "cutscene",
            Self::Underwater => "underwater",
        }
    }

    #[must_use]
    pub const fn default_priority(self) -> i32 {
        match self {
            Self::Gameplay => 0,
            Self::Pause => 20,
            Self::Cutscene => 30,
            Self::Underwater => 40,
        }
    }

    #[must_use]
    pub fn build(self) -> AudioBusSnapshot {
        match self {
            Self::Gameplay => AudioBusSnapshot::new(self.name(), self.default_priority()),
            Self::Pause => AudioBusSnapshot::new(self.name(), self.default_priority())
                .with_bus_params(AudioBus::BgmAmbience, 0.35, false, 2_400.0)
                .with_bus_params(AudioBus::WorldSfx, 0.15, false, 1_200.0)
                .with_bus_params(AudioBus::PlayerCritical, 0.25, false, 1_800.0)
                .with_bus_params(AudioBus::Ui, 1.0, false, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ),
            Self::Cutscene => AudioBusSnapshot::new(self.name(), self.default_priority())
                .with_bus_params(AudioBus::BgmAmbience, 0.55, false, 18_000.0)
                .with_bus_params(AudioBus::WorldSfx, 0.35, false, 6_000.0)
                .with_bus_params(
                    AudioBus::PlayerCritical,
                    1.0,
                    false,
                    DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                )
                .with_bus_params(AudioBus::Ui, 0.50, false, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ),
            Self::Underwater => AudioBusSnapshot::new(self.name(), self.default_priority())
                .with_bus_params(AudioBus::BgmAmbience, 0.65, false, 900.0)
                .with_bus_params(AudioBus::WorldSfx, 0.55, false, 650.0)
                .with_bus_params(AudioBus::PlayerCritical, 0.75, false, 1_100.0)
                .with_bus_params(AudioBus::Ui, 1.0, false, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioBusSnapshotState {
    pub gain: f32,
    pub muted: bool,
    pub lowpass_cutoff_hz: f32,
}

impl Default for AudioBusSnapshotState {
    fn default() -> Self {
        Self {
            gain: 1.0,
            muted: false,
            lowpass_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        }
    }
}

impl AudioBusSnapshotState {
    #[must_use]
    pub const fn for_bus_default(bus: AudioBus) -> Self {
        Self {
            gain: bus.default_policy().volume,
            muted: false,
            lowpass_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        }
    }

    #[must_use]
    pub const fn new(gain: f32, muted: bool, lowpass_cutoff_hz: f32) -> Self {
        Self {
            gain,
            muted,
            lowpass_cutoff_hz,
        }
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.gain.is_finite()
            || !(0.0..=1.0).contains(&self.gain)
            || !self.lowpass_cutoff_hz.is_finite()
            || !(MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&self.lowpass_cutoff_hz)
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let gain = if self.gain.is_nan() || self.gain == f32::INFINITY {
            1.0
        } else if self.gain == f32::NEG_INFINITY {
            0.0
        } else {
            self.gain.clamp(0.0, 1.0)
        };
        let lowpass_cutoff_hz = if self.lowpass_cutoff_hz.is_finite() {
            self.lowpass_cutoff_hz
                .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
        } else {
            DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
        };
        Self {
            gain,
            muted: self.muted,
            lowpass_cutoff_hz,
        }
    }

    #[must_use]
    pub fn effective_gain(&self) -> f32 {
        let clean = self.sanitized();
        if clean.muted { 0.0 } else { clean.gain }
    }

    #[must_use]
    pub fn to_blended_state(self) -> AudioBusBlendedState {
        let clean = self.sanitized();
        AudioBusBlendedState {
            gain: if clean.muted { 0.0 } else { clean.gain },
            muted: clean.muted,
            lowpass_cutoff_hz: clean.lowpass_cutoff_hz,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioBusBlendedState {
    pub gain: f32,
    pub muted: bool,
    pub lowpass_cutoff_hz: f32,
}

impl Default for AudioBusBlendedState {
    fn default() -> Self {
        Self {
            gain: 1.0,
            muted: false,
            lowpass_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AudioBusSnapshot {
    pub name: String,
    pub priority: i32,
    pub buses: BTreeMap<AudioBus, AudioBusSnapshotState>,
}

impl AudioBusSnapshot {
    #[must_use]
    pub fn new(name: impl Into<String>, priority: i32) -> Self {
        let mut buses = BTreeMap::new();
        for bus in AudioBus::ALL {
            buses.insert(bus, AudioBusSnapshotState::for_bus_default(bus));
        }
        Self {
            name: name.into(),
            priority,
            buses,
        }
    }

    #[must_use]
    pub fn default_mix() -> Self {
        Self::new("default", 0)
    }

    #[must_use]
    pub fn from_preset(preset: MixerSnapshotPreset) -> Self {
        preset.build()
    }

    #[must_use]
    pub fn with_bus(mut self, bus: AudioBus, state: AudioBusSnapshotState) -> Self {
        self.buses.insert(bus, state);
        self
    }

    #[must_use]
    pub fn with_bus_params(
        mut self,
        bus: AudioBus,
        gain: f32,
        muted: bool,
        lowpass_cutoff_hz: f32,
    ) -> Self {
        self.buses.insert(
            bus,
            AudioBusSnapshotState::new(gain, muted, lowpass_cutoff_hz),
        );
        self
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.name.trim().is_empty()
            || self
                .buses
                .values()
                .any(AudioBusSnapshotState::has_malformed_params)
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let mut clean_buses = BTreeMap::new();
        for bus in AudioBus::ALL {
            let state = self
                .buses
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus))
                .sanitized();
            clean_buses.insert(bus, state);
        }
        Self {
            name: self.name,
            priority: self.priority,
            buses: clean_buses,
        }
    }

    #[must_use]
    pub fn bus_state(&self, bus: AudioBus) -> AudioBusSnapshotState {
        self.buses
            .get(&bus)
            .copied()
            .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus))
            .sanitized()
    }
}

#[derive(Debug, Clone, PartialEq)]
struct SnapshotTransition {
    from: [AudioBusBlendedState; 4],
    to: [AudioBusSnapshotState; 4],
    elapsed_secs: f32,
    duration_secs: f32,
    target_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AudioSnapshotBlender {
    baseline: BTreeMap<AudioBus, AudioBusSnapshotState>,
    snapshots: BTreeMap<String, AudioBusSnapshot>,
    active_snapshots: BTreeSet<String>,
    dominant_snapshot: Option<String>,
    current: BTreeMap<AudioBus, AudioBusBlendedState>,
    transition: Option<SnapshotTransition>,
}

impl Default for AudioSnapshotBlender {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioSnapshotBlender {
    #[must_use]
    pub fn new() -> Self {
        let mut baseline = BTreeMap::new();
        let mut current = BTreeMap::new();
        for bus in AudioBus::ALL {
            let state = AudioBusSnapshotState::for_bus_default(bus);
            baseline.insert(bus, state);
            current.insert(bus, state.to_blended_state());
        }
        Self {
            baseline,
            snapshots: BTreeMap::new(),
            active_snapshots: BTreeSet::new(),
            dominant_snapshot: None,
            current,
            transition: None,
        }
    }

    pub fn set_baseline_bus_state(&mut self, bus: AudioBus, state: AudioBusSnapshotState) {
        let clean = state.sanitized();
        self.baseline.insert(bus, clean);
        if self.active_snapshots.is_empty() && self.transition.is_none() {
            self.current.insert(bus, clean.to_blended_state());
        }
    }

    pub fn register_snapshot(&mut self, snapshot: AudioBusSnapshot) -> bool {
        if snapshot.name.trim().is_empty() {
            return false;
        }
        let clean = snapshot.sanitized();
        let name = clean.name.clone();
        self.snapshots.insert(name.clone(), clean);
        if self.active_snapshots.contains(&name) {
            self.retune_to_dominant(0.0);
        }
        true
    }

    pub fn remove_snapshot(&mut self, name: &str) -> bool {
        let existed = self.snapshots.remove(name).is_some();
        if self.active_snapshots.remove(name) {
            self.retune_to_dominant(0.0);
        }
        existed
    }

    #[must_use]
    pub fn snapshot(&self, name: &str) -> Option<&AudioBusSnapshot> {
        self.snapshots.get(name)
    }

    #[must_use]
    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    #[must_use]
    pub fn snapshot_names(&self) -> Vec<&str> {
        self.snapshots.keys().map(String::as_str).collect()
    }

    pub fn register_preset(&mut self, preset: MixerSnapshotPreset) -> bool {
        self.register_snapshot(preset.build())
    }

    pub fn register_standard_presets(&mut self) {
        for preset in MixerSnapshotPreset::ALL {
            let _ = self.register_preset(preset);
        }
    }

    pub fn activate_preset(&mut self, preset: MixerSnapshotPreset, transition_secs: f32) -> bool {
        self.activate_snapshot(preset.name(), transition_secs)
    }

    pub fn deactivate_preset(&mut self, preset: MixerSnapshotPreset, transition_secs: f32) -> bool {
        self.deactivate_snapshot(preset.name(), transition_secs)
    }

    pub fn activate_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !self.snapshots.contains_key(name) {
            return false;
        }
        if !self.active_snapshots.contains(name) {
            self.active_snapshots.insert(name.to_owned());
        }
        self.retune_to_dominant(transition_secs);
        true
    }

    pub fn deactivate_snapshot(&mut self, name: &str, transition_secs: f32) -> bool {
        if !self.active_snapshots.remove(name) {
            return false;
        }
        self.retune_to_dominant(transition_secs);
        true
    }

    pub fn clear_active_snapshots(&mut self, transition_secs: f32) {
        if self.active_snapshots.is_empty() && self.dominant_snapshot.is_none() {
            return;
        }
        self.active_snapshots.clear();
        self.retune_to_dominant(transition_secs);
    }

    pub fn clear_active_and_transitions(&mut self) {
        self.active_snapshots.clear();
        self.dominant_snapshot = None;
        self.transition = None;
        for bus in AudioBus::ALL {
            let state = self
                .baseline
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
            self.current.insert(bus, state.to_blended_state());
        }
    }

    pub fn step(&mut self, dt_secs: f32) -> &BTreeMap<AudioBus, AudioBusBlendedState> {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return &self.current;
        }
        let clean_dt = dt_secs.clamp(0.0, 10.0);
        let Some(mut tr) = self.transition.take() else {
            return &self.current;
        };

        tr.elapsed_secs = (tr.elapsed_secs + clean_dt).min(tr.duration_secs);
        let raw_t = if tr.duration_secs <= 1e-6 {
            1.0
        } else {
            (tr.elapsed_secs / tr.duration_secs).clamp(0.0, 1.0)
        };
        let shaped = (raw_t * raw_t * (3.0 - 2.0 * raw_t)).clamp(0.0, 1.0);

        for bus in AudioBus::ALL {
            let idx = bus.priority() as usize;
            let from = tr.from[idx];
            let to = tr.to[idx].sanitized();
            let blended = if raw_t >= 1.0 {
                to.to_blended_state()
            } else {
                blend_bus_state(from, to, shaped)
            };
            self.current.insert(bus, blended);
        }

        if raw_t < 1.0 {
            self.transition = Some(tr);
        }
        &self.current
    }

    #[must_use]
    pub const fn is_transitioning(&self) -> bool {
        self.transition.is_some()
    }

    #[must_use]
    pub fn is_active_or_transitioning(&self) -> bool {
        !self.active_snapshots.is_empty() || self.transition.is_some()
    }

    #[must_use]
    pub fn transition_progress(&self) -> f32 {
        let Some(tr) = &self.transition else {
            return 1.0;
        };
        if tr.duration_secs <= 1e-6 {
            1.0
        } else {
            (tr.elapsed_secs / tr.duration_secs).clamp(0.0, 1.0)
        }
    }

    #[must_use]
    pub fn active_snapshot_name(&self) -> Option<&str> {
        self.dominant_snapshot.as_deref()
    }

    #[must_use]
    pub const fn active_snapshot_names(&self) -> &BTreeSet<String> {
        &self.active_snapshots
    }

    #[must_use]
    pub fn current_bus_state(&self, bus: AudioBus) -> AudioBusBlendedState {
        self.current
            .get(&bus)
            .copied()
            .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus).to_blended_state())
    }

    #[must_use]
    pub const fn current_states(&self) -> &BTreeMap<AudioBus, AudioBusBlendedState> {
        &self.current
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;

        for bus in AudioBus::ALL {
            hash_u8(&mut h, bus.priority());
            let base = self
                .baseline
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
            hash_snapshot_state(&mut h, base);

            let cur = self.current_bus_state(bus);
            hash_blended_state(&mut h, cur);
        }

        hash_u64(&mut h, self.snapshots.len() as u64);
        for (name, snap) in &self.snapshots {
            hash_str(&mut h, name);
            hash_i32(&mut h, snap.priority);
            for bus in AudioBus::ALL {
                hash_u8(&mut h, bus.priority());
                hash_snapshot_state(&mut h, snap.bus_state(bus));
            }
        }

        hash_u64(&mut h, self.active_snapshots.len() as u64);
        for name in &self.active_snapshots {
            hash_str(&mut h, name);
        }

        match &self.dominant_snapshot {
            Some(name) => {
                hash_u8(&mut h, 1);
                hash_str(&mut h, name);
            }
            None => hash_u8(&mut h, 0),
        }

        match &self.transition {
            Some(tr) => {
                hash_u8(&mut h, 1);
                hash_f32(&mut h, tr.elapsed_secs);
                hash_f32(&mut h, tr.duration_secs);
                match &tr.target_name {
                    Some(name) => {
                        hash_u8(&mut h, 1);
                        hash_str(&mut h, name);
                    }
                    None => hash_u8(&mut h, 0),
                }
                for bus in AudioBus::ALL {
                    let idx = bus.priority() as usize;
                    hash_blended_state(&mut h, tr.from[idx]);
                    hash_snapshot_state(&mut h, tr.to[idx]);
                }
            }
            None => hash_u8(&mut h, 0),
        }

        h
    }

    #[must_use]
    pub fn encode_deterministic_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&SNAPSHOT_CODEC_MAGIC);
        buf.extend_from_slice(&SNAPSHOT_CODEC_VERSION.to_le_bytes());
        self.write_deterministic(&mut buf);
        buf
    }

    pub fn decode_deterministic_bytes(bytes: &[u8]) -> Result<Self, AudioError> {
        let mut cursor = bytes;
        let magic = read_bytes::<4>(&mut cursor)?;
        if magic != SNAPSHOT_CODEC_MAGIC {
            return Err(AudioError::InvalidSnapshot {
                reason: "invalid mixer snapshot blender magic".to_owned(),
            });
        }
        let version = read_u16(&mut cursor)?;
        if version != SNAPSHOT_CODEC_VERSION {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("unsupported mixer snapshot blender version {version}"),
            });
        }
        let decoded = Self::read_deterministic(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(AudioError::InvalidSnapshot {
                reason: "trailing bytes in mixer snapshot blender".to_owned(),
            });
        }
        Ok(decoded)
    }

    pub(crate) fn write_deterministic(&self, buf: &mut Vec<u8>) {
        for bus in AudioBus::ALL {
            let base = self
                .baseline
                .get(&bus)
                .copied()
                .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
            write_snapshot_state(buf, base);
            let cur = self.current_bus_state(bus);
            write_blended_state(buf, cur);
        }

        write_u32(buf, self.snapshots.len() as u32);
        for (name, snap) in &self.snapshots {
            write_str(buf, name);
            write_i32(buf, snap.priority);
            for bus in AudioBus::ALL {
                write_snapshot_state(buf, snap.bus_state(bus));
            }
        }

        write_u32(buf, self.active_snapshots.len() as u32);
        for name in &self.active_snapshots {
            write_str(buf, name);
        }

        match &self.dominant_snapshot {
            Some(name) => {
                buf.push(1);
                write_str(buf, name);
            }
            None => buf.push(0),
        }

        match &self.transition {
            Some(tr) => {
                buf.push(1);
                write_f32(buf, tr.elapsed_secs);
                write_f32(buf, tr.duration_secs);
                match &tr.target_name {
                    Some(name) => {
                        buf.push(1);
                        write_str(buf, name);
                    }
                    None => buf.push(0),
                }
                for bus in AudioBus::ALL {
                    let idx = bus.priority() as usize;
                    write_blended_state(buf, tr.from[idx]);
                    write_snapshot_state(buf, tr.to[idx]);
                }
            }
            None => buf.push(0),
        }
    }

    pub(crate) fn read_deterministic(cursor: &mut &[u8]) -> Result<Self, AudioError> {
        let mut baseline = BTreeMap::new();
        let mut current = BTreeMap::new();
        for bus in AudioBus::ALL {
            let base = read_snapshot_state(cursor)?.sanitized();
            let cur = read_blended_state(cursor)?;
            baseline.insert(bus, base);
            current.insert(bus, cur);
        }

        let snap_count = read_u32(cursor)? as usize;
        if snap_count > 4_096 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("snapshot count {snap_count} exceeds limit"),
            });
        }
        let mut snapshots = BTreeMap::new();
        for _ in 0..snap_count {
            let name = read_str(cursor)?;
            let priority = read_i32(cursor)?;
            let mut buses = BTreeMap::new();
            for bus in AudioBus::ALL {
                buses.insert(bus, read_snapshot_state(cursor)?.sanitized());
            }
            if !name.trim().is_empty() {
                snapshots.insert(
                    name.clone(),
                    AudioBusSnapshot {
                        name,
                        priority,
                        buses,
                    },
                );
            }
        }

        let active_count = read_u32(cursor)? as usize;
        if active_count > 4_096 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("active snapshot count {active_count} exceeds limit"),
            });
        }
        let mut active_snapshots = BTreeSet::new();
        for _ in 0..active_count {
            let name = read_str(cursor)?;
            if snapshots.contains_key(&name) {
                active_snapshots.insert(name);
            }
        }

        let dominant_snapshot = match read_u8(cursor)? {
            0 => None,
            1 => {
                let name = read_str(cursor)?;
                snapshots.contains_key(&name).then_some(name)
            }
            other => {
                return Err(AudioError::InvalidSnapshot {
                    reason: format!("invalid dominant snapshot tag {other}"),
                });
            }
        };

        let transition = match read_u8(cursor)? {
            0 => None,
            1 => {
                let elapsed_secs = read_f32(cursor)?;
                let duration_secs = sanitize_transition_secs(read_f32(cursor)?);
                let target_name = match read_u8(cursor)? {
                    0 => None,
                    1 => Some(read_str(cursor)?),
                    other => {
                        return Err(AudioError::InvalidSnapshot {
                            reason: format!("invalid transition target tag {other}"),
                        });
                    }
                };
                let mut from = [AudioBusBlendedState::default(); 4];
                let mut to = [
                    AudioBusSnapshotState::for_bus_default(AudioBus::BgmAmbience),
                    AudioBusSnapshotState::for_bus_default(AudioBus::WorldSfx),
                    AudioBusSnapshotState::for_bus_default(AudioBus::PlayerCritical),
                    AudioBusSnapshotState::for_bus_default(AudioBus::Ui),
                ];
                for bus in AudioBus::ALL {
                    let idx = bus.priority() as usize;
                    from[idx] = read_blended_state(cursor)?;
                    to[idx] = read_snapshot_state(cursor)?.sanitized();
                }
                let clean_elapsed = if elapsed_secs.is_finite() {
                    elapsed_secs.clamp(0.0, duration_secs)
                } else {
                    0.0
                };
                Some(SnapshotTransition {
                    from,
                    to,
                    elapsed_secs: clean_elapsed,
                    duration_secs,
                    target_name,
                })
            }
            other => {
                return Err(AudioError::InvalidSnapshot {
                    reason: format!("invalid transition tag {other}"),
                });
            }
        };

        Ok(Self {
            baseline,
            snapshots,
            active_snapshots,
            dominant_snapshot,
            current,
            transition,
        })
    }

    fn resolve_dominant_snapshot(&self) -> Option<&AudioBusSnapshot> {
        self.active_snapshots
            .iter()
            .filter_map(|name| self.snapshots.get(name))
            .max_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| a.name.cmp(&b.name))
            })
    }

    fn retune_to_dominant(&mut self, transition_secs: f32) {
        let duration_secs = sanitize_transition_secs(transition_secs);
        let mut target_buses = [
            AudioBusSnapshotState::for_bus_default(AudioBus::BgmAmbience),
            AudioBusSnapshotState::for_bus_default(AudioBus::WorldSfx),
            AudioBusSnapshotState::for_bus_default(AudioBus::PlayerCritical),
            AudioBusSnapshotState::for_bus_default(AudioBus::Ui),
        ];
        let target_name = if let Some(snap) = self.resolve_dominant_snapshot() {
            for bus in AudioBus::ALL {
                target_buses[bus.priority() as usize] = snap
                    .buses
                    .get(&bus)
                    .copied()
                    .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
            }
            Some(snap.name.as_str())
        } else {
            for bus in AudioBus::ALL {
                target_buses[bus.priority() as usize] = self
                    .baseline
                    .get(&bus)
                    .copied()
                    .unwrap_or_else(|| AudioBusSnapshotState::for_bus_default(bus));
            }
            None
        };

        let same_target = self.dominant_snapshot.as_deref() == target_name
            && self
                .transition
                .as_ref()
                .is_none_or(|tr| tr.target_name.as_deref() == target_name && tr.to == target_buses);
        if same_target && !self.needs_reblend(&target_buses) {
            return;
        }

        let target_name_owned = target_name.map(str::to_owned);
        self.dominant_snapshot = target_name_owned.clone();
        if duration_secs <= 1e-6 {
            self.transition = None;
            for bus in AudioBus::ALL {
                let state = target_buses[bus.priority() as usize];
                self.current.insert(bus, state.to_blended_state());
            }
        } else {
            let mut from = [AudioBusBlendedState::default(); 4];
            for bus in AudioBus::ALL {
                from[bus.priority() as usize] = self.current_bus_state(bus);
            }
            self.transition = Some(SnapshotTransition {
                from,
                to: target_buses,
                elapsed_secs: 0.0,
                duration_secs,
                target_name: target_name_owned,
            });
        }
    }

    fn needs_reblend(&self, target_buses: &[AudioBusSnapshotState; 4]) -> bool {
        for bus in AudioBus::ALL {
            let cur = self.current_bus_state(bus);
            let target = target_buses[bus.priority() as usize].to_blended_state();
            if (cur.gain - target.gain).abs() > 1e-5
                || cur.muted != target.muted
                || (cur.lowpass_cutoff_hz - target.lowpass_cutoff_hz).abs() > 1e-2
            {
                return true;
            }
        }
        false
    }
}

fn sanitize_transition_secs(secs: f32) -> f32 {
    if secs.is_finite() && secs > 0.0 {
        secs.clamp(0.0, MAX_SNAPSHOT_TRANSITION_SECS)
    } else {
        0.0
    }
}

fn blend_bus_state(
    from: AudioBusBlendedState,
    to: AudioBusSnapshotState,
    t: f32,
) -> AudioBusBlendedState {
    let clean_t = t.clamp(0.0, 1.0);
    let from_gain = if from.gain.is_finite() {
        from.gain.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let to_gain = to.effective_gain();
    let gain = (from_gain + (to_gain - from_gain) * clean_t).clamp(0.0, 1.0);

    let from_lpf = if from.lowpass_cutoff_hz.is_finite() {
        from.lowpass_cutoff_hz
            .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
    } else {
        DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
    };
    let to_lpf = to
        .lowpass_cutoff_hz
        .clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ);
    let ratio = (to_lpf / from_lpf).clamp(1e-4, 1e4);
    let lowpass_cutoff_hz =
        (from_lpf * ratio.powf(clean_t)).clamp(from_lpf.min(to_lpf), from_lpf.max(to_lpf));

    AudioBusBlendedState {
        gain,
        muted: gain <= 1e-5,
        lowpass_cutoff_hz,
    }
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

fn hash_i32(state: &mut u64, value: i32) {
    hash_bytes(state, &value.to_le_bytes());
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

fn hash_snapshot_state(state: &mut u64, bus_state: AudioBusSnapshotState) {
    hash_f32(state, bus_state.gain);
    hash_u8(state, u8::from(bus_state.muted));
    hash_f32(state, bus_state.lowpass_cutoff_hz);
}

fn hash_blended_state(state: &mut u64, bus_state: AudioBusBlendedState) {
    hash_f32(state, bus_state.gain);
    hash_u8(state, u8::from(bus_state.muted));
    hash_f32(state, bus_state.lowpass_cutoff_hz);
}

fn write_i32(buf: &mut Vec<u8>, value: i32) {
    buf.extend_from_slice(&value.to_le_bytes());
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

fn write_snapshot_state(buf: &mut Vec<u8>, bus_state: AudioBusSnapshotState) {
    write_f32(buf, bus_state.gain);
    buf.push(u8::from(bus_state.muted));
    write_f32(buf, bus_state.lowpass_cutoff_hz);
}

fn write_blended_state(buf: &mut Vec<u8>, bus_state: AudioBusBlendedState) {
    write_f32(buf, bus_state.gain);
    buf.push(u8::from(bus_state.muted));
    write_f32(buf, bus_state.lowpass_cutoff_hz);
}

fn read_bytes<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], AudioError> {
    if cursor.len() < N {
        return Err(AudioError::InvalidSnapshot {
            reason: "unexpected end of mixer snapshot blender".to_owned(),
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

fn read_i32(cursor: &mut &[u8]) -> Result<i32, AudioError> {
    Ok(i32::from_le_bytes(read_bytes::<4>(cursor)?))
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
            reason: "invalid string length in mixer snapshot blender".to_owned(),
        });
    }
    let slice = &cursor[..len];
    *cursor = &cursor[len..];
    String::from_utf8(slice.to_vec()).map_err(|_| AudioError::InvalidSnapshot {
        reason: "invalid utf-8 string in mixer snapshot blender".to_owned(),
    })
}

fn read_snapshot_state(cursor: &mut &[u8]) -> Result<AudioBusSnapshotState, AudioError> {
    let gain = read_f32(cursor)?;
    let muted = read_u8(cursor)? != 0;
    let lowpass_cutoff_hz = read_f32(cursor)?;
    Ok(AudioBusSnapshotState {
        gain,
        muted,
        lowpass_cutoff_hz,
    })
}

fn read_blended_state(cursor: &mut &[u8]) -> Result<AudioBusBlendedState, AudioError> {
    let gain = read_f32(cursor)?;
    let muted = read_u8(cursor)? != 0;
    let lowpass_cutoff_hz = read_f32(cursor)?;
    let clean_gain = if gain.is_finite() {
        gain.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let clean_lpf = if lowpass_cutoff_hz.is_finite() {
        lowpass_cutoff_hz.clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
    } else {
        DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ
    };
    Ok(AudioBusBlendedState {
        gain: clean_gain,
        muted,
        lowpass_cutoff_hz: clean_lpf,
    })
}
