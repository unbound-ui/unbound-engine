use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::device::ActiveInputDevice;
use crate::error::InputError;
use crate::gamepad::{GamepadBackend, RumbleHandle, RumbleSpec};
use crate::types::{ActionId, GamepadId, canonical_f32};

pub const HAPTIC_TRACE_MAGIC: &[u8; 4] = b"UBHP";
pub const HAPTIC_TRACE_VERSION: u16 = 1;
pub const DEFAULT_MAX_ACTIVE_HAPTIC_EFFECTS: usize = 16;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RumbleEnvelope {
    #[default]
    Constant,
    LinearDecay,
    EaseOutQuad,
    Pulse {
        on_ticks: u32,
        off_ticks: u32,
    },
}

impl RumbleEnvelope {
    #[must_use]
    pub fn evaluate(self, elapsed_ticks: u32, duration_ticks: u32) -> f32 {
        if duration_ticks == 0 || elapsed_ticks >= duration_ticks {
            return 0.0;
        }
        let val = match self {
            Self::Constant => 1.0,
            Self::LinearDecay => 1.0 - (elapsed_ticks as f32 / duration_ticks as f32),
            Self::EaseOutQuad => {
                let rem = 1.0 - (elapsed_ticks as f32 / duration_ticks as f32);
                rem * rem
            }
            Self::Pulse {
                on_ticks,
                off_ticks,
            } => {
                if on_ticks == 0 {
                    0.0
                } else {
                    let period = on_ticks.saturating_add(off_ticks).max(1);
                    if (elapsed_ticks % period) < on_ticks {
                        1.0
                    } else {
                        0.0
                    }
                }
            }
        };
        canonical_f32(val.clamp(0.0, 1.0))
    }

    pub(crate) const fn tag_u8(self) -> u8 {
        match self {
            Self::Constant => 0,
            Self::LinearDecay => 1,
            Self::EaseOutQuad => 2,
            Self::Pulse { .. } => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HapticTarget {
    #[default]
    ActiveGamepad,
    Gamepad(GamepadId),
    AllConnected,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HapticCommand {
    pub target: HapticTarget,
    pub strong_magnitude: f32,
    pub weak_magnitude: f32,
    pub duration_ticks: u32,
    pub envelope: RumbleEnvelope,
    pub priority: u8,
    pub tag: Option<u32>,
}

impl HapticCommand {
    #[must_use]
    pub fn new(
        target: HapticTarget,
        strong_magnitude: f32,
        weak_magnitude: f32,
        duration_ticks: u32,
    ) -> Self {
        Self {
            target,
            strong_magnitude: sanitize_magnitude(strong_magnitude),
            weak_magnitude: sanitize_magnitude(weak_magnitude),
            duration_ticks,
            envelope: RumbleEnvelope::Constant,
            priority: 128,
            tag: None,
        }
    }

    #[must_use]
    pub fn from_millis(
        target: HapticTarget,
        strong_magnitude: f32,
        weak_magnitude: f32,
        duration_ms: u32,
        tick_rate_hz: u32,
    ) -> Self {
        let duration_ticks = if duration_ms == 0 {
            0
        } else {
            let hz = u64::from(tick_rate_hz.max(1));
            let ticks = (u64::from(duration_ms).saturating_mul(hz)).div_ceil(1000);
            u32::try_from(ticks).unwrap_or(u32::MAX)
        };
        Self::new(target, strong_magnitude, weak_magnitude, duration_ticks)
    }

    #[must_use]
    pub const fn with_envelope(mut self, envelope: RumbleEnvelope) -> Self {
        self.envelope = envelope;
        self
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub const fn with_tag(mut self, tag: u32) -> Self {
        self.tag = Some(tag);
        self
    }

    #[must_use]
    pub fn with_tag_name(mut self, name: &str) -> Self {
        self.tag = Some(ActionId::from_name(name).0);
        self
    }

    #[must_use]
    pub fn is_effective(&self) -> bool {
        self.duration_ticks > 0 && (self.strong_magnitude > 0.0 || self.weak_magnitude > 0.0)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RumbleMotorLevel {
    pub strong: f32,
    pub weak: f32,
}

impl RumbleMotorLevel {
    pub const ZERO: Self = Self {
        strong: 0.0,
        weak: 0.0,
    };

    #[must_use]
    pub fn new(strong: f32, weak: f32) -> Self {
        Self {
            strong: sanitize_magnitude(strong),
            weak: sanitize_magnitude(weak),
        }
    }

    #[must_use]
    pub fn is_zero(self) -> bool {
        self.strong == 0.0 && self.weak == 0.0
    }

    #[must_use]
    pub fn bit_eq(self, other: Self) -> bool {
        canonical_f32(self.strong).to_bits() == canonical_f32(other.strong).to_bits()
            && canonical_f32(self.weak).to_bits() == canonical_f32(other.weak).to_bits()
    }

    #[must_use]
    pub fn to_rumble_spec(self, duration_ms: u32) -> RumbleSpec {
        RumbleSpec::new(self.strong, self.weak, duration_ms)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HapticTraceEntry {
    pub tick: u64,
    pub gamepad: GamepadId,
    pub level: RumbleMotorLevel,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HapticTraceEvent {
    Submitted {
        tick: u64,
        target: HapticTarget,
        strong: f32,
        weak: f32,
        duration_ticks: u32,
        envelope: RumbleEnvelope,
        priority: u8,
        tag: Option<u32>,
    },
    Coalesced {
        tick: u64,
        tag: u32,
    },
    Evicted {
        tick: u64,
        evicted_priority: u8,
        incoming_priority: u8,
    },
    CancelledOnDisconnect {
        tick: u64,
        gamepad: GamepadId,
        cancelled_count: u32,
    },
    StoppedAll {
        tick: u64,
    },
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct HapticTrace {
    pub motor_frames: Vec<HapticTraceEntry>,
    pub events: Vec<HapticTraceEvent>,
}

impl HapticTrace {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.motor_frames.is_empty() && self.events.is_empty()
    }

    pub fn clear(&mut self) {
        self.motor_frames.clear();
        self.events.clear();
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.motor_frames.len() as u64);
        for frame in &self.motor_frames {
            hasher.write_u64(frame.tick);
            hasher.write_u32(frame.gamepad.0);
            hasher.write_f32(canonical_f32(frame.level.strong));
            hasher.write_f32(canonical_f32(frame.level.weak));
        }
        hasher.write_u64(self.events.len() as u64);
        for ev in &self.events {
            write_trace_event_det(&mut hasher, *ev);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.motor_frames.len() as u64);
        for frame in &self.motor_frames {
            hasher.write_u64(frame.tick);
            hasher.write_u32(frame.gamepad.0);
            hasher.write_f32(canonical_f32(frame.level.strong));
            hasher.write_f32(canonical_f32(frame.level.weak));
        }
        hasher.write_u64(self.events.len() as u64);
        for ev in &self.events {
            write_trace_event_blake3(hasher, *ev);
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&(self.motor_frames.len() as u32).to_le_bytes());
        for frame in &self.motor_frames {
            payload.extend_from_slice(&frame.tick.to_le_bytes());
            payload.extend_from_slice(&frame.gamepad.0.to_le_bytes());
            payload.extend_from_slice(&canonical_f32(frame.level.strong).to_bits().to_le_bytes());
            payload.extend_from_slice(&canonical_f32(frame.level.weak).to_bits().to_le_bytes());
        }
        let mut checksum_hasher = DeterministicHasher::new();
        checksum_hasher.write_bytes(&payload);
        let checksum = checksum_hasher.finish();

        let mut out = Vec::with_capacity(4 + 2 + 8 + payload.len());
        out.extend_from_slice(HAPTIC_TRACE_MAGIC);
        out.extend_from_slice(&HAPTIC_TRACE_VERSION.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InputError> {
        if bytes.len() < 14 {
            return Err(InputError::UnexpectedEof);
        }
        if &bytes[0..4] != HAPTIC_TRACE_MAGIC {
            return Err(InputError::InvalidReplayHeader(
                "invalid haptic trace magic",
            ));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != HAPTIC_TRACE_VERSION {
            return Err(InputError::UnsupportedReplayVersion {
                found: version,
                expected: HAPTIC_TRACE_VERSION,
            });
        }
        let expected_checksum = u64::from_le_bytes([
            bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13],
        ]);
        let payload = &bytes[14..];
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(payload);
        let actual_checksum = hasher.finish();
        if actual_checksum != expected_checksum {
            return Err(InputError::ChecksumMismatch {
                expected: expected_checksum,
                actual: actual_checksum,
            });
        }

        if payload.len() < 4 {
            return Err(InputError::UnexpectedEof);
        }
        let count = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let expected_len = 4usize
            .checked_add(count.checked_mul(20).ok_or(InputError::UnexpectedEof)?)
            .ok_or(InputError::UnexpectedEof)?;
        if payload.len() != expected_len {
            return Err(InputError::UnexpectedEof);
        }

        let mut motor_frames = Vec::with_capacity(count);
        let mut offset = 4usize;
        for _ in 0..count {
            let tick = u64::from_le_bytes([
                payload[offset],
                payload[offset + 1],
                payload[offset + 2],
                payload[offset + 3],
                payload[offset + 4],
                payload[offset + 5],
                payload[offset + 6],
                payload[offset + 7],
            ]);
            let gid = u32::from_le_bytes([
                payload[offset + 8],
                payload[offset + 9],
                payload[offset + 10],
                payload[offset + 11],
            ]);
            let strong = f32::from_bits(u32::from_le_bytes([
                payload[offset + 12],
                payload[offset + 13],
                payload[offset + 14],
                payload[offset + 15],
            ]));
            let weak = f32::from_bits(u32::from_le_bytes([
                payload[offset + 16],
                payload[offset + 17],
                payload[offset + 18],
                payload[offset + 19],
            ]));
            offset += 20;
            motor_frames.push(HapticTraceEntry {
                tick,
                gamepad: GamepadId(gid),
                level: RumbleMotorLevel::new(strong, weak),
            });
        }

        Ok(Self {
            motor_frames,
            events: Vec::new(),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
struct ActiveHapticEffect {
    seq: u64,
    start_tick: u64,
    command: HapticCommand,
}

#[derive(Debug, Clone)]
pub struct HapticController {
    max_active_effects: usize,
    enabled: bool,
    intensity_scale: f32,
    recording_enabled: bool,
    next_seq: u64,
    active_effects: Vec<ActiveHapticEffect>,
    current_levels: BTreeMap<GamepadId, RumbleMotorLevel>,
    last_recorded_levels: BTreeMap<GamepadId, RumbleMotorLevel>,
    trace: HapticTrace,
    backend_handles: BTreeMap<GamepadId, (RumbleHandle, RumbleMotorLevel)>,
    touched: bool,
}

impl Default for HapticController {
    fn default() -> Self {
        Self::new()
    }
}

impl HapticController {
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_active_effects: DEFAULT_MAX_ACTIVE_HAPTIC_EFFECTS,
            enabled: true,
            intensity_scale: 1.0,
            recording_enabled: true,
            next_seq: 0,
            active_effects: Vec::new(),
            current_levels: BTreeMap::new(),
            last_recorded_levels: BTreeMap::new(),
            trace: HapticTrace::new(),
            backend_handles: BTreeMap::new(),
            touched: false,
        }
    }

    #[must_use]
    pub fn with_max_active_effects(mut self, limit: usize) -> Self {
        self.max_active_effects = limit.max(1);
        self.touched = true;
        self
    }

    #[must_use]
    pub const fn is_pristine(&self) -> bool {
        !self.touched
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        self.touched = true;
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_intensity_scale(&mut self, scale: f32) {
        self.intensity_scale = sanitize_magnitude(scale);
        self.touched = true;
    }

    #[must_use]
    pub const fn intensity_scale(&self) -> f32 {
        self.intensity_scale
    }

    pub fn set_recording_enabled(&mut self, enabled: bool) {
        self.recording_enabled = enabled;
        self.touched = true;
    }

    #[must_use]
    pub fn active_effect_count(&self) -> usize {
        self.active_effects.len()
    }

    #[must_use]
    pub fn current_levels(&self) -> &BTreeMap<GamepadId, RumbleMotorLevel> {
        &self.current_levels
    }

    #[must_use]
    pub fn level_for(&self, gamepad: GamepadId) -> RumbleMotorLevel {
        self.current_levels
            .get(&gamepad)
            .copied()
            .unwrap_or(RumbleMotorLevel::ZERO)
    }

    #[must_use]
    pub fn trace(&self) -> &HapticTrace {
        &self.trace
    }

    pub fn clear_trace(&mut self) {
        self.trace.clear();
    }

    pub fn submit(&mut self, tick: u64, mut command: HapticCommand) {
        command.strong_magnitude = sanitize_magnitude(command.strong_magnitude);
        command.weak_magnitude = sanitize_magnitude(command.weak_magnitude);
        if !command.is_effective() {
            return;
        }
        self.touched = true;

        if self.recording_enabled {
            self.trace.events.push(HapticTraceEvent::Submitted {
                tick,
                target: command.target,
                strong: command.strong_magnitude,
                weak: command.weak_magnitude,
                duration_ticks: command.duration_ticks,
                envelope: command.envelope,
                priority: command.priority,
                tag: command.tag,
            });
        }

        if let Some(tag) = command.tag
            && let Some(idx) = self.active_effects.iter().position(|eff| {
                eff.command.target == command.target && eff.command.tag == Some(tag)
            })
        {
            self.next_seq = self.next_seq.saturating_add(1);
            self.active_effects[idx] = ActiveHapticEffect {
                seq: self.next_seq,
                start_tick: tick,
                command,
            };
            if self.recording_enabled {
                self.trace
                    .events
                    .push(HapticTraceEvent::Coalesced { tick, tag });
            }
            return;
        }

        if self.active_effects.len() >= self.max_active_effects
            && let Some((victim_idx, victim_priority)) = self
                .active_effects
                .iter()
                .enumerate()
                .min_by_key(|(_, eff)| (eff.command.priority, eff.seq))
                .map(|(i, eff)| (i, eff.command.priority))
        {
            if command.priority < victim_priority {
                if self.recording_enabled {
                    self.trace.events.push(HapticTraceEvent::Evicted {
                        tick,
                        evicted_priority: command.priority,
                        incoming_priority: command.priority,
                    });
                }
                return;
            }
            self.active_effects.remove(victim_idx);
            if self.recording_enabled {
                self.trace.events.push(HapticTraceEvent::Evicted {
                    tick,
                    evicted_priority: victim_priority,
                    incoming_priority: command.priority,
                });
            }
        }

        self.next_seq = self.next_seq.saturating_add(1);
        self.active_effects.push(ActiveHapticEffect {
            seq: self.next_seq,
            start_tick: tick,
            command,
        });
    }

    pub fn cancel_tag(&mut self, tag: u32) -> usize {
        let before = self.active_effects.len();
        self.active_effects
            .retain(|eff| eff.command.tag != Some(tag));
        before.saturating_sub(self.active_effects.len())
    }

    pub fn on_gamepad_disconnected(&mut self, tick: u64, gamepad: GamepadId) -> usize {
        let before = self.active_effects.len();
        self.active_effects
            .retain(|eff| eff.command.target != HapticTarget::Gamepad(gamepad));
        let cancelled = before.saturating_sub(self.active_effects.len());
        self.current_levels.remove(&gamepad);

        if let Some(prev) = self.last_recorded_levels.remove(&gamepad)
            && !prev.is_zero()
            && self.recording_enabled
        {
            self.trace.motor_frames.push(HapticTraceEntry {
                tick,
                gamepad,
                level: RumbleMotorLevel::ZERO,
            });
        }

        if (cancelled > 0 || self.backend_handles.contains_key(&gamepad)) && self.recording_enabled
        {
            self.touched = true;
            self.trace
                .events
                .push(HapticTraceEvent::CancelledOnDisconnect {
                    tick,
                    gamepad,
                    cancelled_count: u32::try_from(cancelled).unwrap_or(u32::MAX),
                });
        }
        cancelled
    }

    pub fn stop_all(&mut self, tick: u64) {
        self.touched = true;
        self.active_effects.clear();
        self.current_levels.clear();
        let non_zero_pads: Vec<GamepadId> = self
            .last_recorded_levels
            .iter()
            .filter_map(|(&gid, lvl)| (!lvl.is_zero()).then_some(gid))
            .collect();
        for gid in non_zero_pads {
            if self.recording_enabled {
                self.trace.motor_frames.push(HapticTraceEntry {
                    tick,
                    gamepad: gid,
                    level: RumbleMotorLevel::ZERO,
                });
            }
        }
        self.last_recorded_levels.clear();
        if self.recording_enabled {
            self.trace
                .events
                .push(HapticTraceEvent::StoppedAll { tick });
        }
    }

    pub fn step_tick(
        &mut self,
        tick: u64,
        active_device: ActiveInputDevice,
        connected_gamepads: &[GamepadId],
    ) -> &BTreeMap<GamepadId, RumbleMotorLevel> {
        self.active_effects.retain(|eff| {
            let end_tick = eff
                .start_tick
                .saturating_add(u64::from(eff.command.duration_ticks));
            tick < end_tick
        });

        let connected_set: BTreeSet<GamepadId> = connected_gamepads.iter().copied().collect();
        let mut resolved = BTreeMap::<GamepadId, RumbleMotorLevel>::new();

        if self.enabled && self.intensity_scale > 0.0 {
            for eff in &self.active_effects {
                if tick < eff.start_tick {
                    continue;
                }
                let elapsed =
                    u32::try_from(tick.saturating_sub(eff.start_tick)).unwrap_or(u32::MAX);
                let factor = eff
                    .command
                    .envelope
                    .evaluate(elapsed, eff.command.duration_ticks);
                if factor <= 0.0 {
                    continue;
                }
                let strong = sanitize_magnitude(
                    eff.command.strong_magnitude * factor * self.intensity_scale,
                );
                let weak =
                    sanitize_magnitude(eff.command.weak_magnitude * factor * self.intensity_scale);
                if strong == 0.0 && weak == 0.0 {
                    continue;
                }

                match eff.command.target {
                    HapticTarget::ActiveGamepad => {
                        if let Some(gid) = active_device.gamepad_id()
                            && connected_set.contains(&gid)
                        {
                            mix_level(&mut resolved, gid, strong, weak);
                        }
                    }
                    HapticTarget::Gamepad(gid) => {
                        if connected_set.contains(&gid) {
                            mix_level(&mut resolved, gid, strong, weak);
                        }
                    }
                    HapticTarget::AllConnected => {
                        for &gid in &connected_set {
                            mix_level(&mut resolved, gid, strong, weak);
                        }
                    }
                }
            }
        }

        let mut candidate_pads = BTreeSet::<GamepadId>::new();
        candidate_pads.extend(self.last_recorded_levels.keys().copied());
        candidate_pads.extend(resolved.keys().copied());

        for gid in candidate_pads {
            let prev = self
                .last_recorded_levels
                .get(&gid)
                .copied()
                .unwrap_or(RumbleMotorLevel::ZERO);
            let next = resolved
                .get(&gid)
                .copied()
                .unwrap_or(RumbleMotorLevel::ZERO);
            if !prev.bit_eq(next) {
                if self.recording_enabled {
                    self.trace.motor_frames.push(HapticTraceEntry {
                        tick,
                        gamepad: gid,
                        level: next,
                    });
                }
                if next.is_zero() {
                    self.last_recorded_levels.remove(&gid);
                } else {
                    self.last_recorded_levels.insert(gid, next);
                }
            }
        }

        self.current_levels = resolved;
        &self.current_levels
    }

    pub fn flush_to_backend(&mut self, backend: &mut dyn GamepadBackend, step_duration_ms: u32) {
        let duration_ms = step_duration_ms.max(1);

        let stale_pads: Vec<GamepadId> = self
            .backend_handles
            .keys()
            .copied()
            .filter(|gid| self.level_for(*gid).is_zero())
            .collect();
        for gid in stale_pads {
            if let Some((handle, _)) = self.backend_handles.remove(&gid) {
                backend.stop_rumble(handle);
            }
        }

        let updates: Vec<(GamepadId, RumbleMotorLevel)> = self
            .current_levels
            .iter()
            .filter(|(_, lvl)| !lvl.is_zero())
            .map(|(&gid, &lvl)| (gid, lvl))
            .collect();

        for (gid, level) in updates {
            if let Some((old_handle, old_level)) = self.backend_handles.get(&gid).copied() {
                if old_level.bit_eq(level) {
                    continue;
                }
                backend.stop_rumble(old_handle);
                self.backend_handles.remove(&gid);
            }
            if let Ok(new_handle) = backend.play_rumble(gid, level.to_rumble_spec(duration_ms)) {
                self.backend_handles.insert(gid, (new_handle, level));
            }
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.active_effects.clear();
        self.current_levels.clear();
        self.last_recorded_levels.clear();
        self.trace.clear();
        self.backend_handles.clear();
        self.next_seq = 0;
        self.touched = false;
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&[u8::from(self.enabled), u8::from(self.recording_enabled)]);
        hasher.write_f32(canonical_f32(self.intensity_scale));
        hasher.write_u64(self.active_effects.len() as u64);
        for eff in &self.active_effects {
            hasher.write_u64(eff.seq);
            hasher.write_u64(eff.start_tick);
            hasher.write_f32(eff.command.strong_magnitude);
            hasher.write_f32(eff.command.weak_magnitude);
            hasher.write_u32(eff.command.duration_ticks);
            hasher.write_bytes(&[eff.command.envelope.tag_u8(), eff.command.priority]);
        }
        hasher.write_u64(self.trace.state_hash_u64());
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[u8::from(self.enabled), u8::from(self.recording_enabled)]);
        hasher.write_f32(canonical_f32(self.intensity_scale));
        hasher.write_u64(self.active_effects.len() as u64);
        for eff in &self.active_effects {
            hasher.write_u64(eff.seq);
            hasher.write_u64(eff.start_tick);
            hasher.write_f32(eff.command.strong_magnitude);
            hasher.write_f32(eff.command.weak_magnitude);
            hasher.write_u32(eff.command.duration_ticks);
            hasher.write_bytes(&[eff.command.envelope.tag_u8(), eff.command.priority]);
        }
        self.trace.write_blake3(hasher);
    }
}

fn sanitize_magnitude(raw: f32) -> f32 {
    if raw.is_finite() {
        canonical_f32(raw.clamp(0.0, 1.0))
    } else {
        0.0
    }
}

fn mix_level(
    map: &mut BTreeMap<GamepadId, RumbleMotorLevel>,
    gid: GamepadId,
    strong: f32,
    weak: f32,
) {
    let entry = map.entry(gid).or_insert(RumbleMotorLevel::ZERO);
    if strong > entry.strong {
        entry.strong = strong;
    }
    if weak > entry.weak {
        entry.weak = weak;
    }
}

fn write_target_det(hasher: &mut DeterministicHasher, target: HapticTarget) {
    match target {
        HapticTarget::ActiveGamepad => hasher.write_bytes(&[0]),
        HapticTarget::Gamepad(gid) => {
            hasher.write_bytes(&[1]);
            hasher.write_u32(gid.0);
        }
        HapticTarget::AllConnected => hasher.write_bytes(&[2]),
    }
}

fn write_target_blake3(hasher: &mut Blake3Hasher, target: HapticTarget) {
    match target {
        HapticTarget::ActiveGamepad => hasher.write_bytes(&[0]),
        HapticTarget::Gamepad(gid) => {
            hasher.write_bytes(&[1]);
            hasher.write_u32(gid.0);
        }
        HapticTarget::AllConnected => hasher.write_bytes(&[2]),
    }
}

fn write_trace_event_det(hasher: &mut DeterministicHasher, ev: HapticTraceEvent) {
    match ev {
        HapticTraceEvent::Submitted {
            tick,
            target,
            strong,
            weak,
            duration_ticks,
            envelope,
            priority,
            tag,
        } => {
            hasher.write_bytes(&[0, envelope.tag_u8(), priority]);
            hasher.write_u64(tick);
            write_target_det(hasher, target);
            hasher.write_f32(canonical_f32(strong));
            hasher.write_f32(canonical_f32(weak));
            hasher.write_u32(duration_ticks);
            hasher.write_u32(tag.unwrap_or(0));
        }
        HapticTraceEvent::Coalesced { tick, tag } => {
            hasher.write_bytes(&[1]);
            hasher.write_u64(tick);
            hasher.write_u32(tag);
        }
        HapticTraceEvent::Evicted {
            tick,
            evicted_priority,
            incoming_priority,
        } => {
            hasher.write_bytes(&[2, evicted_priority, incoming_priority]);
            hasher.write_u64(tick);
        }
        HapticTraceEvent::CancelledOnDisconnect {
            tick,
            gamepad,
            cancelled_count,
        } => {
            hasher.write_bytes(&[3]);
            hasher.write_u64(tick);
            hasher.write_u32(gamepad.0);
            hasher.write_u32(cancelled_count);
        }
        HapticTraceEvent::StoppedAll { tick } => {
            hasher.write_bytes(&[4]);
            hasher.write_u64(tick);
        }
    }
}

fn write_trace_event_blake3(hasher: &mut Blake3Hasher, ev: HapticTraceEvent) {
    match ev {
        HapticTraceEvent::Submitted {
            tick,
            target,
            strong,
            weak,
            duration_ticks,
            envelope,
            priority,
            tag,
        } => {
            hasher.write_bytes(&[0, envelope.tag_u8(), priority]);
            hasher.write_u64(tick);
            write_target_blake3(hasher, target);
            hasher.write_f32(canonical_f32(strong));
            hasher.write_f32(canonical_f32(weak));
            hasher.write_u32(duration_ticks);
            hasher.write_u32(tag.unwrap_or(0));
        }
        HapticTraceEvent::Coalesced { tick, tag } => {
            hasher.write_bytes(&[1]);
            hasher.write_u64(tick);
            hasher.write_u32(tag);
        }
        HapticTraceEvent::Evicted {
            tick,
            evicted_priority,
            incoming_priority,
        } => {
            hasher.write_bytes(&[2, evicted_priority, incoming_priority]);
            hasher.write_u64(tick);
        }
        HapticTraceEvent::CancelledOnDisconnect {
            tick,
            gamepad,
            cancelled_count,
        } => {
            hasher.write_bytes(&[3]);
            hasher.write_u64(tick);
            hasher.write_u32(gamepad.0);
            hasher.write_u32(cancelled_count);
        }
        HapticTraceEvent::StoppedAll { tick } => {
            hasher.write_bytes(&[4]);
            hasher.write_u64(tick);
        }
    }
}

impl HapticController {
    pub(crate) fn encode_snapshot(&self, w: &mut crate::time_machine::BinWriter) {
        w.write_usize(self.max_active_effects);
        w.write_bool(self.enabled);
        w.write_f32(self.intensity_scale);
        w.write_bool(self.recording_enabled);
        w.write_u64(self.next_seq);

        w.write_usize(self.active_effects.len());
        for eff in &self.active_effects {
            w.write_u64(eff.seq);
            w.write_u64(eff.start_tick);
            match eff.command.target {
                HapticTarget::ActiveGamepad => w.write_u8(0),
                HapticTarget::Gamepad(gid) => {
                    w.write_u8(1);
                    w.write_u32(gid.0);
                }
                HapticTarget::AllConnected => w.write_u8(2),
            }
            w.write_f32(eff.command.strong_magnitude);
            w.write_f32(eff.command.weak_magnitude);
            w.write_u32(eff.command.duration_ticks);
            match eff.command.envelope {
                RumbleEnvelope::Constant => w.write_u8(0),
                RumbleEnvelope::LinearDecay => w.write_u8(1),
                RumbleEnvelope::EaseOutQuad => w.write_u8(2),
                RumbleEnvelope::Pulse {
                    on_ticks,
                    off_ticks,
                } => {
                    w.write_u8(3);
                    w.write_u32(on_ticks);
                    w.write_u32(off_ticks);
                }
            }
            w.write_u8(eff.command.priority);
            w.write_opt_u32(eff.command.tag);
        }

        w.write_usize(self.current_levels.len());
        for (&gid, &lvl) in &self.current_levels {
            w.write_u32(gid.0);
            w.write_f32(lvl.strong);
            w.write_f32(lvl.weak);
        }

        w.write_usize(self.last_recorded_levels.len());
        for (&gid, &lvl) in &self.last_recorded_levels {
            w.write_u32(gid.0);
            w.write_f32(lvl.strong);
            w.write_f32(lvl.weak);
        }

        let trace_bytes = self.trace.to_bytes();
        w.write_blob(&trace_bytes);
        w.write_bool(self.touched);
    }

    pub(crate) fn decode_snapshot(
        r: &mut crate::time_machine::BinReader<'_>,
    ) -> Result<Self, String> {
        let max_active_effects = r.read_len()?;
        let enabled = r.read_bool()?;
        let intensity_scale = r.read_f32()?;
        let recording_enabled = r.read_bool()?;
        let next_seq = r.read_u64()?;

        let eff_len = r.read_len()?;
        let mut active_effects = Vec::with_capacity(eff_len);
        for _ in 0..eff_len {
            let seq = r.read_u64()?;
            let start_tick = r.read_u64()?;
            let target = match r.read_u8()? {
                0 => HapticTarget::ActiveGamepad,
                1 => HapticTarget::Gamepad(GamepadId(r.read_u32()?)),
                2 => HapticTarget::AllConnected,
                other => return Err(format!("invalid HapticTarget tag {other}")),
            };
            let strong_magnitude = r.read_f32()?;
            let weak_magnitude = r.read_f32()?;
            let duration_ticks = r.read_u32()?;
            let envelope = match r.read_u8()? {
                0 => RumbleEnvelope::Constant,
                1 => RumbleEnvelope::LinearDecay,
                2 => RumbleEnvelope::EaseOutQuad,
                3 => RumbleEnvelope::Pulse {
                    on_ticks: r.read_u32()?,
                    off_ticks: r.read_u32()?,
                },
                other => return Err(format!("invalid RumbleEnvelope tag {other}")),
            };
            let priority = r.read_u8()?;
            let tag = r.read_opt_u32()?;
            active_effects.push(ActiveHapticEffect {
                seq,
                start_tick,
                command: HapticCommand {
                    target,
                    strong_magnitude,
                    weak_magnitude,
                    duration_ticks,
                    envelope,
                    priority,
                    tag,
                },
            });
        }

        let cur_len = r.read_len()?;
        let mut current_levels = BTreeMap::new();
        for _ in 0..cur_len {
            let gid = GamepadId(r.read_u32()?);
            let strong = r.read_f32()?;
            let weak = r.read_f32()?;
            current_levels.insert(gid, RumbleMotorLevel { strong, weak });
        }

        let last_len = r.read_len()?;
        let mut last_recorded_levels = BTreeMap::new();
        for _ in 0..last_len {
            let gid = GamepadId(r.read_u32()?);
            let strong = r.read_f32()?;
            let weak = r.read_f32()?;
            last_recorded_levels.insert(gid, RumbleMotorLevel { strong, weak });
        }

        let trace_bytes = r.read_blob()?;
        let trace = HapticTrace::from_bytes(trace_bytes)
            .map_err(|err| format!("failed to decode HapticTrace in input snapshot: {err}"))?;
        let touched = r.read_bool()?;

        Ok(Self {
            max_active_effects,
            enabled,
            intensity_scale,
            recording_enabled,
            next_seq,
            active_effects,
            current_levels,
            last_recorded_levels,
            trace,
            backend_handles: BTreeMap::new(),
            touched,
        })
    }
}
