use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const SOUND_PROPAGATION_DELAY_QUEUE_HASH_DOMAIN: &[u8] =
    b"unbound.audio.sound_propagation_delay_queue.v1";
pub const DEFAULT_SPEED_OF_SOUND_MM_S: u64 = 343_000;
pub const DEFAULT_MAX_DELAY_MS: u64 = 15_000;
pub const DEFAULT_MAX_PENDING_EVENTS: usize = 256;
pub const DEFAULT_AIR_ABSORPTION_PER_100M_PERMILLE: u32 = 150;
pub const DEFAULT_TELEPORT_FLUSH_DISTANCE_MM: u64 = 50_000;
pub const MAX_GAIN_PERMILLE: u32 = 1_000;
pub const MIN_LOWPASS_CUTOFF_HZ: u32 = 800;
pub const MAX_LOWPASS_CUTOFF_HZ: u32 = 20_000;
pub const AIR_ABSORPTION_STEP_MM: u64 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SoundCueId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DelayedSoundSeq(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pos3Mm {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl Pos3Mm {
    pub const ORIGIN: Self = Self { x: 0, y: 0, z: 0 };

    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropagationError {
    InvalidConfig,
    SequenceExhausted,
}

impl fmt::Display for PropagationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => {
                f.write_str("invalid sound propagation config: speed_of_sound_mm_s and max_pending_events must be > 0")
            }
            Self::SequenceExhausted => {
                f.write_str("sound propagation sequence space exhausted")
            }
        }
    }
}

impl std::error::Error for PropagationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropagationConfig {
    pub speed_of_sound_mm_s: u64,
    pub max_delay_ms: u64,
    pub max_pending_events: usize,
    pub air_absorption_per_100m_permille: u32,
    pub teleport_flush_distance_mm: u64,
}

impl Default for PropagationConfig {
    fn default() -> Self {
        Self {
            speed_of_sound_mm_s: DEFAULT_SPEED_OF_SOUND_MM_S,
            max_delay_ms: DEFAULT_MAX_DELAY_MS,
            max_pending_events: DEFAULT_MAX_PENDING_EVENTS,
            air_absorption_per_100m_permille: DEFAULT_AIR_ABSORPTION_PER_100M_PERMILLE,
            teleport_flush_distance_mm: DEFAULT_TELEPORT_FLUSH_DISTANCE_MM,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledAcousticWave {
    pub seq: DelayedSoundSeq,
    pub cue_id: SoundCueId,
    pub emitted_at_ms: u64,
    pub arrival_ms: u64,
    pub travel_dist_mm: u64,
    pub air_gain_permille: u32,
    pub lowpass_cutoff_hz: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingWaveEntry {
    priority: u32,
    wave: ScheduledAcousticWave,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PropagationPieSnapshot {
    config: PropagationConfig,
    listener_pos_mm: Pos3Mm,
    current_time_ms: u64,
    next_seq: u64,
    pending: BTreeMap<DelayedSoundSeq, PendingWaveEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoundPropagationDelayQueue {
    config: PropagationConfig,
    listener_pos_mm: Pos3Mm,
    current_time_ms: u64,
    next_seq: u64,
    pending: BTreeMap<DelayedSoundSeq, PendingWaveEntry>,
    pie_snapshot: Option<PropagationPieSnapshot>,
}

impl Default for SoundPropagationDelayQueue {
    fn default() -> Self {
        Self {
            config: PropagationConfig::default(),
            listener_pos_mm: Pos3Mm::ORIGIN,
            current_time_ms: 0,
            next_seq: 0,
            pending: BTreeMap::new(),
            pie_snapshot: None,
        }
    }
}

impl SoundPropagationDelayQueue {
    pub fn new(config: PropagationConfig) -> Result<Self, PropagationError> {
        if config.speed_of_sound_mm_s == 0 || config.max_pending_events == 0 {
            return Err(PropagationError::InvalidConfig);
        }
        Ok(Self {
            config,
            listener_pos_mm: Pos3Mm::ORIGIN,
            current_time_ms: 0,
            next_seq: 0,
            pending: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &PropagationConfig {
        &self.config
    }

    #[must_use]
    pub const fn listener_pos(&self) -> Pos3Mm {
        self.listener_pos_mm
    }

    pub fn set_listener_pos(&mut self, pos_mm: Pos3Mm) -> usize {
        let travel_u128 = distance_mm_u128(self.listener_pos_mm, pos_mm);
        self.listener_pos_mm = pos_mm;
        if self.config.teleport_flush_distance_mm > 0
            && travel_u128 >= u128::from(self.config.teleport_flush_distance_mm)
        {
            let flushed = self.pending.len();
            self.pending.clear();
            flushed
        } else {
            0
        }
    }

    pub fn emit_sound(
        &mut self,
        cue_id: SoundCueId,
        source_pos_mm: Pos3Mm,
        priority: u32,
    ) -> Result<Option<DelayedSoundSeq>, PropagationError> {
        let dist_u128 = distance_mm_u128(source_pos_mm, self.listener_pos_mm);
        let delay_u128 =
            dist_u128.saturating_mul(1_000) / u128::from(self.config.speed_of_sound_mm_s);
        if delay_u128 > u128::from(self.config.max_delay_ms) {
            return Ok(None);
        }

        let delay_ms = delay_u128 as u64;
        let arrival_ms = self.current_time_ms.saturating_add(delay_ms);
        let travel_dist_mm = u64::try_from(dist_u128).unwrap_or(u64::MAX);
        let (air_gain_permille, lowpass_cutoff_hz) =
            compute_air_absorption(dist_u128, self.config.air_absorption_per_100m_permille);

        let next_seq_after = self
            .next_seq
            .checked_add(1)
            .ok_or(PropagationError::SequenceExhausted)?;

        if self.pending.len() >= self.config.max_pending_events {
            let Some((victim_seq, victim_priority)) = self.select_eviction_victim() else {
                return Ok(None);
            };
            if priority < victim_priority {
                return Ok(None);
            }
            self.pending.remove(&victim_seq);
        }

        let seq = DelayedSoundSeq(self.next_seq);
        self.next_seq = next_seq_after;

        let wave = ScheduledAcousticWave {
            seq,
            cue_id,
            emitted_at_ms: self.current_time_ms,
            arrival_ms,
            travel_dist_mm,
            air_gain_permille,
            lowpass_cutoff_hz,
        };
        self.pending
            .insert(seq, PendingWaveEntry { priority, wave });
        Ok(Some(seq))
    }

    pub fn advance_ms(&mut self, delta_ms: u64) -> Vec<ScheduledAcousticWave> {
        self.current_time_ms = self.current_time_ms.saturating_add(delta_ms);

        let mut ready = Vec::new();
        let mut ready_seqs = Vec::new();
        for (&seq, entry) in &self.pending {
            if entry.wave.arrival_ms <= self.current_time_ms {
                ready_seqs.push(seq);
                ready.push(entry.wave);
            }
        }
        for seq in ready_seqs {
            self.pending.remove(&seq);
        }
        ready.sort_by_key(|wave| (wave.arrival_ms, wave.seq));
        ready
    }

    pub fn cancel_wave(&mut self, seq: DelayedSoundSeq) -> bool {
        self.pending.remove(&seq).is_some()
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub const fn current_time_ms(&self) -> u64 {
        self.current_time_ms
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SOUND_PROPAGATION_DELAY_QUEUE_HASH_DOMAIN);

        hasher.write_u64(self.config.speed_of_sound_mm_s);
        hasher.write_u64(self.config.max_delay_ms);
        hasher.write_u64(self.config.max_pending_events as u64);
        hasher.write_u32(self.config.air_absorption_per_100m_permille);
        hasher.write_u64(self.config.teleport_flush_distance_mm);

        hasher.write_i64(self.listener_pos_mm.x);
        hasher.write_i64(self.listener_pos_mm.y);
        hasher.write_i64(self.listener_pos_mm.z);

        hasher.write_u64(self.current_time_ms);
        hasher.write_u64(self.next_seq);

        hasher.write_u64(self.pending.len() as u64);
        for (&seq, entry) in &self.pending {
            hasher.write_u64(seq.0);
            hasher.write_u32(entry.priority);
            hasher.write_u64(entry.wave.cue_id.0);
            hasher.write_u64(entry.wave.emitted_at_ms);
            hasher.write_u64(entry.wave.arrival_ms);
            hasher.write_u64(entry.wave.travel_dist_mm);
            hasher.write_u32(entry.wave.air_gain_permille);
            hasher.write_u32(entry.wave.lowpass_cutoff_hz);
        }

        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.pending.clear();
        self.listener_pos_mm = Pos3Mm::ORIGIN;
        self.current_time_ms = 0;
        self.next_seq = 0;
    }

    #[must_use]
    fn select_eviction_victim(&self) -> Option<(DelayedSoundSeq, u32)> {
        self.pending
            .iter()
            .min_by_key(|(seq, entry)| (entry.priority, Reverse(entry.wave.arrival_ms), **seq))
            .map(|(&seq, entry)| (seq, entry.priority))
    }
}

impl PieParticipant for SoundPropagationDelayQueue {
    fn participant_name(&self) -> &'static str {
        "sound_propagation_delay_queue"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PropagationPieSnapshot {
            config: self.config,
            listener_pos_mm: self.listener_pos_mm,
            current_time_ms: self.current_time_ms,
            next_seq: self.next_seq,
            pending: self.pending.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.listener_pos_mm = snapshot.listener_pos_mm;
            self.current_time_ms = snapshot.current_time_ms;
            self.next_seq = snapshot.next_seq;
            self.pending = snapshot.pending;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
fn isqrt_u128(n: u128) -> u128 {
    n.isqrt()
}

#[must_use]
fn distance_mm_u128(a: Pos3Mm, b: Pos3Mm) -> u128 {
    let dx = i128::from(a.x) - i128::from(b.x);
    let dy = i128::from(a.y) - i128::from(b.y);
    let dz = i128::from(a.z) - i128::from(b.z);
    let ax = dx.unsigned_abs();
    let ay = dy.unsigned_abs();
    let az = dz.unsigned_abs();
    let max_coord = ax.max(ay).max(az);
    if max_coord == 0 {
        return 0;
    }
    if max_coord <= (1_u128 << 62) {
        let sum_sq = ax * ax + ay * ay + az * az;
        return isqrt_u128(sum_sq);
    }
    let sx = ax >> 2;
    let sy = ay >> 2;
    let sz = az >> 2;
    let sum_sq = sx * sx + sy * sy + sz * sz;
    isqrt_u128(sum_sq) << 2
}

#[must_use]
fn compute_air_absorption(dist_mm: u128, air_absorption_per_100m_permille: u32) -> (u32, u32) {
    let per_100m = u128::from(air_absorption_per_100m_permille.min(MAX_GAIN_PERMILLE));
    let loss = dist_mm.saturating_mul(per_100m) / u128::from(AIR_ABSORPTION_STEP_MM);
    let gain = u128::from(MAX_GAIN_PERMILLE).saturating_sub(loss) as u32;
    let hz_span = u64::from(MAX_LOWPASS_CUTOFF_HZ - MIN_LOWPASS_CUTOFF_HZ);
    let cutoff_hz = MIN_LOWPASS_CUTOFF_HZ
        .saturating_add(((hz_span * u64::from(gain)) / u64::from(MAX_GAIN_PERMILLE)) as u32)
        .clamp(MIN_LOWPASS_CUTOFF_HZ, MAX_LOWPASS_CUTOFF_HZ);
    (gain, cutoff_hz)
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_SPEED_OF_SOUND_MM_S, DelayedSoundSeq, MAX_GAIN_PERMILLE, MAX_LOWPASS_CUTOFF_HZ,
        MIN_LOWPASS_CUTOFF_HZ, Pos3Mm, PropagationConfig, PropagationError, SoundCueId,
        SoundPropagationDelayQueue, distance_mm_u128, isqrt_u128,
    };
    use unbound_engine_core::PieParticipant;

    #[test]
    fn invalid_config_returns_error_without_panicking() {
        let zero_speed = PropagationConfig {
            speed_of_sound_mm_s: 0,
            ..PropagationConfig::default()
        };
        assert_eq!(
            SoundPropagationDelayQueue::new(zero_speed),
            Err(PropagationError::InvalidConfig)
        );

        let zero_capacity = PropagationConfig {
            max_pending_events: 0,
            ..PropagationConfig::default()
        };
        assert_eq!(
            SoundPropagationDelayQueue::new(zero_capacity),
            Err(PropagationError::InvalidConfig)
        );
    }

    #[test]
    fn exact_speed_of_sound_delay_and_air_absorption_math() {
        let config = PropagationConfig {
            speed_of_sound_mm_s: DEFAULT_SPEED_OF_SOUND_MM_S,
            max_delay_ms: 5_000,
            max_pending_events: 16,
            air_absorption_per_100m_permille: 200,
            teleport_flush_distance_mm: 0,
        };
        let mut queue = SoundPropagationDelayQueue::new(config).expect("valid config");

        let seq_zero = queue
            .emit_sound(SoundCueId(1), Pos3Mm::ORIGIN, 10)
            .expect("emit ok")
            .expect("scheduled");
        let seq_343m = queue
            .emit_sound(SoundCueId(2), Pos3Mm::new(343_000, 0, 0), 10)
            .expect("emit ok")
            .expect("scheduled");
        assert_eq!(seq_zero, DelayedSoundSeq(0));
        assert_eq!(seq_343m, DelayedSoundSeq(1));
        assert_eq!(queue.pending_count(), 2);

        let immediate = queue.advance_ms(0);
        assert_eq!(immediate.len(), 1);
        assert_eq!(immediate[0].seq, seq_zero);
        assert_eq!(immediate[0].arrival_ms, 0);
        assert_eq!(immediate[0].travel_dist_mm, 0);
        assert_eq!(immediate[0].air_gain_permille, MAX_GAIN_PERMILLE);
        assert_eq!(immediate[0].lowpass_cutoff_hz, MAX_LOWPASS_CUTOFF_HZ);

        assert!(queue.advance_ms(999).is_empty());
        let arrived = queue.advance_ms(1);
        assert_eq!(arrived.len(), 1);
        assert_eq!(arrived[0].seq, seq_343m);
        assert_eq!(arrived[0].arrival_ms, 1_000);
        assert_eq!(arrived[0].travel_dist_mm, 343_000);
        assert_eq!(arrived[0].air_gain_permille, 314);
        assert!(arrived[0].lowpass_cutoff_hz < MAX_LOWPASS_CUTOFF_HZ);
        assert!(arrived[0].lowpass_cutoff_hz >= MIN_LOWPASS_CUTOFF_HZ);
    }

    #[test]
    fn extreme_coordinates_and_max_delay_overflow_never_panic() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(100), 10);
        assert_eq!(
            distance_mm_u128(Pos3Mm::new(0, 0, 0), Pos3Mm::new(3_000, 4_000, 0)),
            5_000
        );

        let mut queue = SoundPropagationDelayQueue::new(PropagationConfig {
            speed_of_sound_mm_s: 1,
            max_delay_ms: 10_000,
            max_pending_events: 8,
            air_absorption_per_100m_permille: 500,
            teleport_flush_distance_mm: 50_000,
        })
        .expect("valid config");

        let _ = queue.set_listener_pos(Pos3Mm::new(i64::MIN, i64::MIN, i64::MIN));
        let extreme = queue
            .emit_sound(
                SoundCueId(99),
                Pos3Mm::new(i64::MAX, i64::MAX, i64::MAX),
                100,
            )
            .expect("must not error");
        assert!(extreme.is_none());
        assert_eq!(queue.pending_count(), 0);
    }

    #[test]
    fn bounded_queue_eviction_and_cancel_follow_deterministic_order() {
        let mut queue = SoundPropagationDelayQueue::new(PropagationConfig {
            speed_of_sound_mm_s: 100_000,
            max_delay_ms: 10_000,
            max_pending_events: 2,
            air_absorption_per_100m_permille: 100,
            teleport_flush_distance_mm: 0,
        })
        .expect("valid config");

        let s0 = queue
            .emit_sound(SoundCueId(10), Pos3Mm::new(100_000, 0, 0), 5)
            .expect("ok")
            .expect("scheduled");
        let s1 = queue
            .emit_sound(SoundCueId(11), Pos3Mm::new(300_000, 0, 0), 5)
            .expect("ok")
            .expect("scheduled");

        // Lower priority than minimum in queue -> dropped.
        let dropped = queue
            .emit_sound(SoundCueId(12), Pos3Mm::new(50_000, 0, 0), 4)
            .expect("ok");
        assert!(dropped.is_none());
        assert_eq!(queue.pending_count(), 2);

        // Higher priority -> evicts (priority ASC, arrival_ms DESC, seq ASC) => s1 (arrival 3000ms).
        let s2 = queue
            .emit_sound(SoundCueId(13), Pos3Mm::new(200_000, 0, 0), 8)
            .expect("ok")
            .expect("scheduled");
        assert_eq!(queue.pending_count(), 2);
        assert!(!queue.cancel_wave(s1));
        assert!(queue.cancel_wave(s0));
        assert_eq!(queue.pending_count(), 1);

        let ready = queue.advance_ms(2_500);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].seq, s2);
    }

    #[test]
    fn teleport_flush_and_pie_reset_preserve_clean_state_hash() {
        let mut queue = SoundPropagationDelayQueue::new(PropagationConfig {
            speed_of_sound_mm_s: 343_000,
            max_delay_ms: 10_000,
            max_pending_events: 8,
            air_absorption_per_100m_permille: 150,
            teleport_flush_distance_mm: 20_000,
        })
        .expect("valid config");

        let baseline = queue.state_hash();
        queue.capture_pie_snapshot();

        let _ = queue
            .emit_sound(SoundCueId(1), Pos3Mm::new(343_000, 0, 0), 5)
            .expect("ok");
        assert_ne!(queue.state_hash(), baseline);
        assert_eq!(queue.pending_count(), 1);

        // Small step below teleport threshold does not flush.
        assert_eq!(queue.set_listener_pos(Pos3Mm::new(10_000, 0, 0)), 0);
        assert_eq!(queue.pending_count(), 1);

        // Large jump >= teleport_flush_distance_mm flushes pending waves.
        assert_eq!(queue.set_listener_pos(Pos3Mm::new(40_000, 0, 0)), 1);
        assert_eq!(queue.pending_count(), 0);

        queue.reset_for_pie();
        assert_eq!(queue.state_hash(), baseline);
        assert_eq!(queue.current_time_ms(), 0);
        assert_eq!(queue.listener_pos(), Pos3Mm::ORIGIN);

        queue.restore_pie_snapshot();
        assert_eq!(queue.state_hash(), baseline);
        assert_eq!(queue.participant_name(), "sound_propagation_delay_queue");
    }
}
