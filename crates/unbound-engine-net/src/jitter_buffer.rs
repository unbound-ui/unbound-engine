use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::types::PPM_SCALE;

/// Domain separator for BLAKE3 state hashing of [`JitterBuffer`].
pub const JITTER_BUFFER_HASH_DOMAIN: &[u8] = b"unbound-engine-net::jitter_buffer::v1";

/// Fixed-point scale for jitter estimation (`1_000` milli-ticks = `1` simulation tick).
pub const JITTER_MILLI_SCALE: u64 = 1_000;

/// Default minimum target playout buffer delay in simulation ticks.
pub const DEFAULT_MIN_DELAY_TICKS: u32 = 1;
/// Default maximum target playout buffer delay in simulation ticks.
pub const DEFAULT_MAX_DELAY_TICKS: u32 = 16;
/// Maximum allowed playout buffer delay in simulation ticks.
pub const MAX_ALLOWED_DELAY_TICKS: u32 = 600;

/// Default maximum buffered packet capacity.
pub const DEFAULT_MAX_CAPACITY: usize = 128;
/// Maximum allowed buffered packet capacity.
pub const MAX_ALLOWED_CAPACITY: usize = 4_096;

/// Default late packet drop window beyond playout tick.
pub const DEFAULT_LATE_DROP_WINDOW_TICKS: u32 = 8;
/// Maximum allowed late packet drop window in ticks.
pub const MAX_ALLOWED_LATE_DROP_WINDOW_TICKS: u32 = 600;

/// Default jitter threshold (in milli-ticks) above current target delay to step up buffering.
pub const DEFAULT_STEP_UP_THRESHOLD_MILLI: u64 = 500;
/// Default safety margin (in milli-ticks) below current target delay required to step down buffering.
pub const DEFAULT_STEP_DOWN_THRESHOLD_MILLI: u64 = 1_000;
/// Default consecutive low-jitter samples required before stepping target delay down.
pub const DEFAULT_STEP_DOWN_HOLD_TICKS: u32 = 16;

/// Default integer EMA smoothing factor in PPM (`62_500` PPM = `1/16`, RFC 3550 style).
pub const DEFAULT_EMA_ALPHA_PPM: u32 = 62_500;

/// Minimum bounded history size for recently delivered sequence deduplication.
const MIN_RECENT_DELIVERED_WINDOW: usize = 64;
/// Maximum bounded history size for recently delivered sequence deduplication.
const MAX_RECENT_DELIVERED_WINDOW: usize = 4_096;

/// Validation errors for [`JitterBufferConfig::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JitterBufferError {
    /// `min_delay_ticks` exceeded `max_delay_ticks`.
    InvertedDelayBounds {
        /// Configured minimum delay in ticks.
        min_delay_ticks: u32,
        /// Configured maximum delay in ticks.
        max_delay_ticks: u32,
    },
    /// Delay bound exceeded [`MAX_ALLOWED_DELAY_TICKS`].
    DelayOutOfRange {
        /// Offending delay value in ticks.
        value: u32,
        /// Maximum permitted delay value in ticks.
        max: u32,
    },
    /// Queue capacity was zero or exceeded [`MAX_ALLOWED_CAPACITY`].
    CapacityOutOfRange {
        /// Offending capacity value.
        value: usize,
        /// Maximum permitted capacity.
        max: usize,
    },
    /// Late drop window exceeded [`MAX_ALLOWED_LATE_DROP_WINDOW_TICKS`].
    LateDropWindowOutOfRange {
        /// Offending late drop window in ticks.
        value: u32,
        /// Maximum permitted late drop window in ticks.
        max: u32,
    },
    /// EMA alpha exceeded [`PPM_SCALE`].
    EmaAlphaOutOfRange {
        /// Offending EMA alpha in PPM.
        value: u32,
        /// Maximum permitted EMA alpha in PPM.
        max: u32,
    },
}

impl fmt::Display for JitterBufferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvertedDelayBounds {
                min_delay_ticks,
                max_delay_ticks,
            } => write!(
                f,
                "min_delay_ticks ({min_delay_ticks}) must be <= max_delay_ticks ({max_delay_ticks})"
            ),
            Self::DelayOutOfRange { value, max } => {
                write!(f, "delay ticks ({value}) exceeds maximum allowed ({max})")
            }
            Self::CapacityOutOfRange { value, max } => {
                write!(f, "max_capacity ({value}) must be within 1..={max}")
            }
            Self::LateDropWindowOutOfRange { value, max } => {
                write!(
                    f,
                    "late_drop_window_ticks ({value}) exceeds maximum allowed ({max})"
                )
            }
            Self::EmaAlphaOutOfRange { value, max } => {
                write!(f, "ema_alpha_ppm ({value}) exceeds maximum allowed ({max})")
            }
        }
    }
}

impl Error for JitterBufferError {}

/// Configuration for [`JitterBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JitterBufferConfig {
    /// Minimum target playout delay in simulation ticks.
    pub min_delay_ticks: u32,
    /// Maximum target playout delay in simulation ticks.
    pub max_delay_ticks: u32,
    /// Maximum number of packets buffered simultaneously before backpressure drops new packets.
    pub max_capacity: usize,
    /// Additional ticks beyond target playout tick before a late packet is dropped.
    pub late_drop_window_ticks: u32,
    /// Milli-tick margin above current target delay that triggers an adaptive step up.
    pub step_up_threshold_milli: u64,
    /// Milli-tick margin below current target delay required to count toward stepping down.
    pub step_down_threshold_milli: u64,
    /// Consecutive low-jitter samples required before reducing target delay by one tick.
    pub step_down_hold_ticks: u32,
    /// Integer EMA smoothing factor in parts-per-million (`0..=PPM_SCALE`).
    pub ema_alpha_ppm: u32,
}

impl Default for JitterBufferConfig {
    fn default() -> Self {
        Self {
            min_delay_ticks: DEFAULT_MIN_DELAY_TICKS,
            max_delay_ticks: DEFAULT_MAX_DELAY_TICKS,
            max_capacity: DEFAULT_MAX_CAPACITY,
            late_drop_window_ticks: DEFAULT_LATE_DROP_WINDOW_TICKS,
            step_up_threshold_milli: DEFAULT_STEP_UP_THRESHOLD_MILLI,
            step_down_threshold_milli: DEFAULT_STEP_DOWN_THRESHOLD_MILLI,
            step_down_hold_ticks: DEFAULT_STEP_DOWN_HOLD_TICKS,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
        }
    }
}

impl JitterBufferConfig {
    /// Validates configuration parameters strictly without mutating them.
    pub fn validate(&self) -> Result<(), JitterBufferError> {
        if self.min_delay_ticks > self.max_delay_ticks {
            return Err(JitterBufferError::InvertedDelayBounds {
                min_delay_ticks: self.min_delay_ticks,
                max_delay_ticks: self.max_delay_ticks,
            });
        }
        if self.max_delay_ticks > MAX_ALLOWED_DELAY_TICKS {
            return Err(JitterBufferError::DelayOutOfRange {
                value: self.max_delay_ticks,
                max: MAX_ALLOWED_DELAY_TICKS,
            });
        }
        if self.max_capacity == 0 || self.max_capacity > MAX_ALLOWED_CAPACITY {
            return Err(JitterBufferError::CapacityOutOfRange {
                value: self.max_capacity,
                max: MAX_ALLOWED_CAPACITY,
            });
        }
        if self.late_drop_window_ticks > MAX_ALLOWED_LATE_DROP_WINDOW_TICKS {
            return Err(JitterBufferError::LateDropWindowOutOfRange {
                value: self.late_drop_window_ticks,
                max: MAX_ALLOWED_LATE_DROP_WINDOW_TICKS,
            });
        }
        if self.ema_alpha_ppm > PPM_SCALE {
            return Err(JitterBufferError::EmaAlphaOutOfRange {
                value: self.ema_alpha_ppm,
                max: PPM_SCALE,
            });
        }
        Ok(())
    }

    /// Returns a panic-free sanitized configuration with inverted bounds normalized and clamped.
    ///
    /// Note: `max_capacity == 0` is preserved so callers can exercise zero-capacity backpressure
    /// safely without panicking.
    #[must_use]
    pub const fn sanitized(self) -> Self {
        let (min_raw, max_raw) = if self.min_delay_ticks <= self.max_delay_ticks {
            (self.min_delay_ticks, self.max_delay_ticks)
        } else {
            (self.max_delay_ticks, self.min_delay_ticks)
        };
        let min_delay_ticks = if min_raw > MAX_ALLOWED_DELAY_TICKS {
            MAX_ALLOWED_DELAY_TICKS
        } else {
            min_raw
        };
        let max_delay_ticks = if max_raw > MAX_ALLOWED_DELAY_TICKS {
            MAX_ALLOWED_DELAY_TICKS
        } else {
            max_raw
        };
        let max_capacity = if self.max_capacity > MAX_ALLOWED_CAPACITY {
            MAX_ALLOWED_CAPACITY
        } else {
            self.max_capacity
        };
        let late_drop_window_ticks =
            if self.late_drop_window_ticks > MAX_ALLOWED_LATE_DROP_WINDOW_TICKS {
                MAX_ALLOWED_LATE_DROP_WINDOW_TICKS
            } else {
                self.late_drop_window_ticks
            };
        let ema_alpha_ppm = if self.ema_alpha_ppm > PPM_SCALE {
            PPM_SCALE
        } else {
            self.ema_alpha_ppm
        };

        Self {
            min_delay_ticks,
            max_delay_ticks,
            max_capacity,
            late_drop_window_ticks,
            step_up_threshold_milli: self.step_up_threshold_milli,
            step_down_threshold_milli: self.step_down_threshold_milli,
            step_down_hold_ticks: self.step_down_hold_ticks,
            ema_alpha_ppm,
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.min_delay_ticks);
        hasher.write_u32(self.max_delay_ticks);
        hasher.write_u64(self.max_capacity as u64);
        hasher.write_u32(self.late_drop_window_ticks);
        hasher.write_u64(self.step_up_threshold_milli);
        hasher.write_u64(self.step_down_threshold_milli);
        hasher.write_u32(self.step_down_hold_ticks);
        hasher.write_u32(self.ema_alpha_ppm);
    }
}

/// Packet envelope buffered and reordered by [`JitterBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JitterPacket<T> {
    /// Wrapping 32-bit packet sequence number.
    pub seq: u32,
    /// Sender simulation tick when the packet was produced.
    pub send_tick: u64,
    /// Receiver simulation tick when the packet arrived.
    pub arrival_tick: u64,
    /// Opaque packet payload.
    pub payload: T,
}

impl<T> JitterPacket<T> {
    /// Creates a new [`JitterPacket`].
    #[must_use]
    pub const fn new(seq: u32, send_tick: u64, arrival_tick: u64, payload: T) -> Self {
        Self {
            seq,
            send_tick,
            arrival_tick,
            payload,
        }
    }
}

/// Structured outcome returned by [`JitterBuffer::push`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JitterPushOutcome {
    /// Packet was accepted into the reorder buffer.
    Accepted,
    /// Packet was rejected because its sequence number is already buffered or recently delivered.
    DroppedDuplicate,
    /// Packet was rejected because it arrived after its sequence or late-drop window expired.
    DroppedLate,
    /// Packet was rejected due to queue capacity backpressure.
    DroppedQueueFull,
}

/// Deterministic statistics snapshot for [`JitterBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JitterStats {
    /// Estimated mean absolute arrival jitter in fixed-point milli-ticks (`1_000` = `1` tick).
    pub estimated_jitter_milli_ticks: u64,
    /// Estimated arrival jitter rounded up to whole simulation ticks.
    pub estimated_jitter_ticks: u32,
    /// Current adaptive target playout delay in simulation ticks.
    pub current_target_delay_ticks: u32,
    /// Number of packets currently stored in the reorder queue.
    pub buffered_packets: usize,
    /// Total packets submitted via [`JitterBuffer::push`].
    pub received_count: u64,
    /// Total packets accepted into the reorder queue.
    pub accepted_count: u64,
    /// Total packets released in order via [`JitterBuffer::poll_ready`].
    pub delivered_count: u64,
    /// Total duplicate packets dropped.
    pub duplicate_dropped_count: u64,
    /// Total late or expired packets dropped.
    pub late_dropped_count: u64,
    /// Total packets dropped due to queue full backpressure.
    pub full_dropped_count: u64,
    /// Total accepted packets that arrived out of sequence order.
    pub out_of_order_count: u64,
    /// Total missing sequence gaps skipped during ordered release.
    pub lost_gap_count: u64,
    /// Total backward tick inputs observed across `push` and `poll_ready`.
    pub backward_tick_count: u64,
}

#[derive(Debug, Clone)]
struct JitterBufferRuntimeState<T> {
    queue: BTreeMap<u32, JitterPacket<T>>,
    recent_delivered: BTreeSet<u32>,
    recent_delivered_order: VecDeque<u32>,
    next_expected_seq: Option<u32>,
    highest_seen_seq: Option<u32>,
    last_transit: Option<i128>,
    base_transit: Option<i128>,
    last_arrival_tick: Option<u64>,
    last_poll_tick: Option<u64>,
    estimated_jitter_milli_ticks: u64,
    current_target_delay_ticks: u32,
    stable_low_jitter_ticks: u32,
    received_count: u64,
    accepted_count: u64,
    delivered_count: u64,
    duplicate_dropped_count: u64,
    late_dropped_count: u64,
    full_dropped_count: u64,
    out_of_order_count: u64,
    lost_gap_count: u64,
    backward_tick_count: u64,
}

impl<T> JitterBufferRuntimeState<T> {
    fn initial(initial_delay_ticks: u32) -> Self {
        Self {
            queue: BTreeMap::new(),
            recent_delivered: BTreeSet::new(),
            recent_delivered_order: VecDeque::new(),
            next_expected_seq: None,
            highest_seen_seq: None,
            last_transit: None,
            base_transit: None,
            last_arrival_tick: None,
            last_poll_tick: None,
            estimated_jitter_milli_ticks: 0,
            current_target_delay_ticks: initial_delay_ticks,
            stable_low_jitter_ticks: 0,
            received_count: 0,
            accepted_count: 0,
            delivered_count: 0,
            duplicate_dropped_count: 0,
            late_dropped_count: 0,
            full_dropped_count: 0,
            out_of_order_count: 0,
            lost_gap_count: 0,
            backward_tick_count: 0,
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.queue.len() as u64);
        for (&seq, packet) in &self.queue {
            hasher.write_u32(seq);
            hasher.write_u64(packet.send_tick);
            hasher.write_u64(packet.arrival_tick);
        }

        hasher.write_u64(self.recent_delivered.len() as u64);
        for &seq in &self.recent_delivered {
            hasher.write_u32(seq);
        }

        hasher.write_u64(self.recent_delivered_order.len() as u64);
        for &seq in &self.recent_delivered_order {
            hasher.write_u32(seq);
        }

        write_opt_u32(hasher, self.next_expected_seq);
        write_opt_u32(hasher, self.highest_seen_seq);
        write_opt_i128(hasher, self.last_transit);
        write_opt_i128(hasher, self.base_transit);
        write_opt_u64(hasher, self.last_arrival_tick);
        write_opt_u64(hasher, self.last_poll_tick);

        hasher.write_u64(self.estimated_jitter_milli_ticks);
        hasher.write_u32(self.current_target_delay_ticks);
        hasher.write_u32(self.stable_low_jitter_ticks);

        hasher.write_u64(self.received_count);
        hasher.write_u64(self.accepted_count);
        hasher.write_u64(self.delivered_count);
        hasher.write_u64(self.duplicate_dropped_count);
        hasher.write_u64(self.late_dropped_count);
        hasher.write_u64(self.full_dropped_count);
        hasher.write_u64(self.out_of_order_count);
        hasher.write_u64(self.lost_gap_count);
        hasher.write_u64(self.backward_tick_count);
    }
}

#[derive(Debug, Clone)]
struct JitterBufferPieSnapshot<T> {
    config: JitterBufferConfig,
    runtime: JitterBufferRuntimeState<T>,
}

/// Deterministic receiver-side adaptive jitter buffer and out-of-order packet reorderer.
///
/// Uses integer-only fixed-point EMA jitter estimation (zero floating-point arithmetic) and a
/// [`BTreeMap`] keyed by wrapping `u32` sequence numbers for strictly ordered, panic-free release.
#[derive(Debug, Clone)]
pub struct JitterBuffer<T> {
    config: JitterBufferConfig,
    runtime: JitterBufferRuntimeState<T>,
    pie_snapshot: Option<Box<JitterBufferPieSnapshot<T>>>,
}

impl<T> Default for JitterBuffer<T> {
    fn default() -> Self {
        Self::new(JitterBufferConfig::default())
    }
}

impl<T> JitterBuffer<T> {
    /// Creates a new [`JitterBuffer`], safely normalizing inverted or out-of-range configuration
    /// parameters without panicking.
    #[must_use]
    pub fn new(config: JitterBufferConfig) -> Self {
        let sanitized = config.sanitized();
        let runtime = JitterBufferRuntimeState::initial(sanitized.min_delay_ticks);
        Self {
            config: sanitized,
            runtime,
            pie_snapshot: None,
        }
    }

    /// Creates a new [`JitterBuffer`] only if `config` passes strict [`JitterBufferConfig::validate`].
    pub fn try_new(config: JitterBufferConfig) -> Result<Self, JitterBufferError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// Returns the active sanitized configuration.
    #[must_use]
    pub const fn config(&self) -> JitterBufferConfig {
        self.config
    }

    /// Returns the number of packets currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.runtime.queue.len()
    }

    /// Returns `true` when no packets are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.runtime.queue.is_empty()
    }

    /// Returns the current adaptive target playout delay in simulation ticks.
    #[must_use]
    pub const fn current_target_delay_ticks(&self) -> u32 {
        self.runtime.current_target_delay_ticks
    }

    /// Returns the next expected delivery sequence number once delivery has started.
    #[must_use]
    pub const fn next_expected_seq(&self) -> Option<u32> {
        self.runtime.next_expected_seq
    }

    /// Returns a deterministic snapshot of buffer statistics.
    #[must_use]
    pub fn stats(&self) -> JitterStats {
        let jitter_ticks_u64 = self
            .runtime
            .estimated_jitter_milli_ticks
            .div_ceil(JITTER_MILLI_SCALE);
        let estimated_jitter_ticks = u32::try_from(jitter_ticks_u64).unwrap_or(u32::MAX);
        JitterStats {
            estimated_jitter_milli_ticks: self.runtime.estimated_jitter_milli_ticks,
            estimated_jitter_ticks,
            current_target_delay_ticks: self.runtime.current_target_delay_ticks,
            buffered_packets: self.runtime.queue.len(),
            received_count: self.runtime.received_count,
            accepted_count: self.runtime.accepted_count,
            delivered_count: self.runtime.delivered_count,
            duplicate_dropped_count: self.runtime.duplicate_dropped_count,
            late_dropped_count: self.runtime.late_dropped_count,
            full_dropped_count: self.runtime.full_dropped_count,
            out_of_order_count: self.runtime.out_of_order_count,
            lost_gap_count: self.runtime.lost_gap_count,
            backward_tick_count: self.runtime.backward_tick_count,
        }
    }

    /// Pushes a received packet into the jitter buffer.
    ///
    /// Handles duplicates, expired/late packets, queue-full backpressure, wrapping sequence
    /// numbers, and backward tick inputs deterministically without panicking.
    pub fn push(&mut self, packet: JitterPacket<T>) -> JitterPushOutcome {
        self.runtime.received_count = self.runtime.received_count.saturating_add(1);

        let effective_arrival_tick = if let Some(prev_arrival) = self.runtime.last_arrival_tick {
            if packet.arrival_tick < prev_arrival {
                self.runtime.backward_tick_count =
                    self.runtime.backward_tick_count.saturating_add(1);
                prev_arrival
            } else {
                self.runtime.last_arrival_tick = Some(packet.arrival_tick);
                packet.arrival_tick
            }
        } else {
            self.runtime.last_arrival_tick = Some(packet.arrival_tick);
            packet.arrival_tick
        };

        if self.runtime.queue.contains_key(&packet.seq)
            || self.runtime.recent_delivered.contains(&packet.seq)
        {
            self.runtime.duplicate_dropped_count =
                self.runtime.duplicate_dropped_count.saturating_add(1);
            return JitterPushOutcome::DroppedDuplicate;
        }

        if let Some(expected) = self.runtime.next_expected_seq
            && seq_lt(packet.seq, expected)
        {
            self.runtime.late_dropped_count = self.runtime.late_dropped_count.saturating_add(1);
            return JitterPushOutcome::DroppedLate;
        }

        let transit = i128::from(effective_arrival_tick) - i128::from(packet.send_tick);
        let candidate_base_transit = self
            .runtime
            .base_transit
            .map_or(transit, |base| base.min(transit));

        if let Some(last_poll_tick) = self.runtime.last_poll_tick {
            let playout = compute_playout_tick(
                packet.send_tick,
                candidate_base_transit,
                self.runtime.current_target_delay_ticks,
            );
            let deadline = playout.saturating_add(u64::from(self.config.late_drop_window_ticks));
            if deadline < last_poll_tick {
                self.runtime.late_dropped_count = self.runtime.late_dropped_count.saturating_add(1);
                return JitterPushOutcome::DroppedLate;
            }
        }

        if self.config.max_capacity == 0 || self.runtime.queue.len() >= self.config.max_capacity {
            self.runtime.full_dropped_count = self.runtime.full_dropped_count.saturating_add(1);
            return JitterPushOutcome::DroppedQueueFull;
        }

        if let Some(highest) = self.runtime.highest_seen_seq {
            if seq_lt(packet.seq, highest) {
                self.runtime.out_of_order_count = self.runtime.out_of_order_count.saturating_add(1);
            } else {
                self.runtime.highest_seen_seq = Some(packet.seq);
            }
        } else {
            self.runtime.highest_seen_seq = Some(packet.seq);
        }

        self.update_jitter_and_delay(transit);
        self.runtime.queue.insert(packet.seq, packet);
        self.runtime.accepted_count = self.runtime.accepted_count.saturating_add(1);

        JitterPushOutcome::Accepted
    }

    /// Polls all packets that are ready for ordered playout at `current_tick`.
    ///
    /// Releases packets strictly in logical wrapping sequence order, skips missing sequence gaps
    /// once a later packet reaches its playout time, and evicts packets older than
    /// `late_drop_window_ticks`.
    #[must_use]
    pub fn poll_ready(&mut self, current_tick: u64) -> Vec<JitterPacket<T>> {
        if let Some(prev_poll) = self.runtime.last_poll_tick
            && current_tick < prev_poll
        {
            self.runtime.backward_tick_count = self.runtime.backward_tick_count.saturating_add(1);
            return Vec::new();
        }
        self.runtime.last_poll_tick = Some(current_tick);

        if self.runtime.queue.is_empty() {
            return Vec::new();
        }

        let ordered_keys =
            logical_ordered_keys(&self.runtime.queue, self.runtime.next_expected_seq);
        let base_transit = self.runtime.base_transit.unwrap_or(0);
        let target_delay = self.runtime.current_target_delay_ticks;
        let late_window = u64::from(self.config.late_drop_window_ticks);
        let mut ready = Vec::new();

        for seq in ordered_keys {
            let Some(packet_ref) = self.runtime.queue.get(&seq) else {
                continue;
            };
            let playout = compute_playout_tick(packet_ref.send_tick, base_transit, target_delay);
            let deadline = playout.saturating_add(late_window);

            if deadline < current_tick {
                let _ = self.runtime.queue.remove(&seq);
                self.account_gap_before(seq);
                self.runtime.late_dropped_count = self.runtime.late_dropped_count.saturating_add(1);
                self.runtime.next_expected_seq = Some(seq.wrapping_add(1));
                continue;
            }

            if playout <= current_tick {
                if let Some(packet) = self.runtime.queue.remove(&seq) {
                    self.account_gap_before(seq);
                    self.record_delivered(seq);
                    self.runtime.delivered_count = self.runtime.delivered_count.saturating_add(1);
                    self.runtime.next_expected_seq = Some(seq.wrapping_add(1));
                    ready.push(packet);
                }
            } else {
                // Strictly preserve sequence order: stop at the first packet not yet ready.
                break;
            }
        }

        ready
    }

    /// Resets all runtime queues, jitter estimator state, and counters while preserving config.
    pub fn reset(&mut self) {
        self.runtime = JitterBufferRuntimeState::initial(self.config.min_delay_ticks);
    }

    /// Computes a domain-separated BLAKE3 digest covering config, buffered sequence metadata,
    /// jitter estimation state, and all counters.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(JITTER_BUFFER_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn update_jitter_and_delay(&mut self, transit: i128) {
        self.runtime.base_transit = Some(
            self.runtime
                .base_transit
                .map_or(transit, |base| base.min(transit)),
        );

        if let Some(prev_transit) = self.runtime.last_transit {
            let delta_ticks_u128 = transit.abs_diff(prev_transit);
            let max_ticks_u128 = u128::from(u64::MAX / JITTER_MILLI_SCALE);
            let clamped_ticks = delta_ticks_u128.min(max_ticks_u128);
            let sample_milli = clamped_ticks.saturating_mul(u128::from(JITTER_MILLI_SCALE));

            let alpha = u128::from(self.config.ema_alpha_ppm);
            let scale = u128::from(PPM_SCALE);
            let prev_ema = u128::from(self.runtime.estimated_jitter_milli_ticks);
            let next_ema = (scale
                .saturating_sub(alpha)
                .saturating_mul(prev_ema)
                .saturating_add(alpha.saturating_mul(sample_milli)))
                / scale;
            self.runtime.estimated_jitter_milli_ticks = u64::try_from(next_ema).unwrap_or(u64::MAX);

            self.adapt_target_delay();
        }

        self.runtime.last_transit = Some(transit);
    }

    fn adapt_target_delay(&mut self) {
        let current_delay = self.runtime.current_target_delay_ticks;
        let current_delay_milli = u64::from(current_delay).saturating_mul(JITTER_MILLI_SCALE);
        let jitter_milli = self.runtime.estimated_jitter_milli_ticks;

        let step_up_trigger =
            current_delay_milli.saturating_sub(self.config.step_up_threshold_milli);
        if jitter_milli > step_up_trigger && current_delay < self.config.max_delay_ticks {
            let needed_ticks_u64 = jitter_milli
                .saturating_add(self.config.step_up_threshold_milli)
                .div_ceil(JITTER_MILLI_SCALE);
            let needed_ticks = u32::try_from(needed_ticks_u64).unwrap_or(u32::MAX);
            let stepped = current_delay
                .saturating_add(1)
                .max(needed_ticks)
                .min(self.config.max_delay_ticks);
            self.runtime.current_target_delay_ticks = stepped;
            self.runtime.stable_low_jitter_ticks = 0;
            return;
        }

        let step_down_limit =
            current_delay_milli.saturating_sub(self.config.step_down_threshold_milli);
        if jitter_milli <= step_down_limit && current_delay > self.config.min_delay_ticks {
            self.runtime.stable_low_jitter_ticks =
                self.runtime.stable_low_jitter_ticks.saturating_add(1);
            if self.runtime.stable_low_jitter_ticks >= self.config.step_down_hold_ticks {
                self.runtime.current_target_delay_ticks = current_delay
                    .saturating_sub(1)
                    .max(self.config.min_delay_ticks);
                self.runtime.stable_low_jitter_ticks = 0;
            }
        } else {
            self.runtime.stable_low_jitter_ticks = 0;
        }
    }

    fn account_gap_before(&mut self, seq: u32) {
        if let Some(expected) = self.runtime.next_expected_seq
            && seq_gt(seq, expected)
        {
            let gap = seq.wrapping_sub(expected);
            self.runtime.lost_gap_count =
                self.runtime.lost_gap_count.saturating_add(u64::from(gap));
        }
    }

    fn record_delivered(&mut self, seq: u32) {
        if !self.runtime.recent_delivered.insert(seq) {
            return;
        }
        self.runtime.recent_delivered_order.push_back(seq);
        let limit = self
            .config
            .max_capacity
            .saturating_mul(2)
            .clamp(MIN_RECENT_DELIVERED_WINDOW, MAX_RECENT_DELIVERED_WINDOW);
        while self.runtime.recent_delivered_order.len() > limit {
            if let Some(evicted) = self.runtime.recent_delivered_order.pop_front() {
                self.runtime.recent_delivered.remove(&evicted);
            }
        }
    }
}

impl<T: Clone> PieParticipant for JitterBuffer<T> {
    fn participant_name(&self) -> &'static str {
        "net_jitter_buffer"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(JitterBufferPieSnapshot {
            config: self.config,
            runtime: self.runtime.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.runtime = snapshot.runtime;
        } else {
            self.reset();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Compares two wrapping 32-bit sequence numbers using RFC 1982 half-space arithmetic.
#[must_use]
pub const fn seq_cmp(a: u32, b: u32) -> Ordering {
    let diff = a.wrapping_sub(b);
    if diff == 0 {
        Ordering::Equal
    } else if diff < 0x8000_0000 {
        Ordering::Greater
    } else {
        Ordering::Less
    }
}

#[must_use]
const fn seq_lt(a: u32, b: u32) -> bool {
    matches!(seq_cmp(a, b), Ordering::Less)
}

#[must_use]
const fn seq_gt(a: u32, b: u32) -> bool {
    matches!(seq_cmp(a, b), Ordering::Greater)
}

#[must_use]
fn compute_playout_tick(send_tick: u64, base_transit: i128, target_delay_ticks: u32) -> u64 {
    let expected_arrival = i128::from(send_tick).saturating_add(base_transit);
    let clamped_arrival = if expected_arrival <= 0 {
        0
    } else {
        u64::try_from(expected_arrival).unwrap_or(u64::MAX)
    };
    clamped_arrival.saturating_add(u64::from(target_delay_ticks))
}

#[must_use]
fn logical_ordered_keys<T>(
    queue: &BTreeMap<u32, JitterPacket<T>>,
    next_expected_seq: Option<u32>,
) -> Vec<u32> {
    if queue.is_empty() {
        return Vec::new();
    }

    let pivot = if let Some(expected) = next_expected_seq {
        expected
    } else {
        let first = queue.keys().next().copied().unwrap_or(0);
        let last = queue.keys().next_back().copied().unwrap_or(0);
        if last.wrapping_sub(first) >= 0x8000_0000 {
            0x8000_0000
        } else {
            first
        }
    };

    let mut keys = Vec::with_capacity(queue.len());
    for (&seq, _) in queue.range(pivot..) {
        keys.push(seq);
    }
    for (&seq, _) in queue.range(..pivot) {
        keys.push(seq);
    }
    keys
}

fn write_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    hasher.write_bool(value.is_some());
    hasher.write_u32(value.unwrap_or(0));
}

fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    hasher.write_bool(value.is_some());
    hasher.write_u64(value.unwrap_or(0));
}

fn write_opt_i128(hasher: &mut Blake3Hasher, value: Option<i128>) {
    hasher.write_bool(value.is_some());
    hasher.write_bytes(&value.unwrap_or(0).to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_config_normalizes_inverted_and_clamped_bounds() {
        let cfg = JitterBufferConfig {
            min_delay_ticks: 20,
            max_delay_ticks: 4,
            max_capacity: MAX_ALLOWED_CAPACITY + 100,
            late_drop_window_ticks: MAX_ALLOWED_LATE_DROP_WINDOW_TICKS + 50,
            ema_alpha_ppm: PPM_SCALE + 1,
            ..JitterBufferConfig::default()
        };
        assert!(cfg.validate().is_err());

        let buf: JitterBuffer<u32> = JitterBuffer::new(cfg);
        assert_eq!(buf.config().min_delay_ticks, 4);
        assert_eq!(buf.config().max_delay_ticks, 20);
        assert_eq!(buf.config().max_capacity, MAX_ALLOWED_CAPACITY);
        assert_eq!(
            buf.config().late_drop_window_ticks,
            MAX_ALLOWED_LATE_DROP_WINDOW_TICKS
        );
        assert_eq!(buf.config().ema_alpha_ppm, PPM_SCALE);
        assert_eq!(buf.current_target_delay_ticks(), 4);
    }

    #[test]
    fn seq_cmp_handles_u32_wraparound() {
        assert_eq!(seq_cmp(u32::MAX, 0), Ordering::Less);
        assert_eq!(seq_cmp(0, u32::MAX), Ordering::Greater);
        assert_eq!(seq_cmp(u32::MAX - 1, u32::MAX), Ordering::Less);
        assert_eq!(seq_cmp(1, u32::MAX), Ordering::Greater);
        assert_eq!(seq_cmp(42, 42), Ordering::Equal);
    }
}
