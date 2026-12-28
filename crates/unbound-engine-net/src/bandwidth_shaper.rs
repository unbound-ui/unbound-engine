//! Deterministic network bandwidth shaper, priority packet scheduler, and AIMD congestion controller.
//!
//! All pacing, aging, and congestion arithmetic is strictly integer and fixed-point (`PPM_SCALE`),
//! avoiding floating-point drift and non-deterministic hash collections (`HashMap`/`HashSet`).
//! Every stateful component provides PIE [`reset`](NetworkBandwidthController::reset) isolation
//! and a BLAKE3 [`state_hash`](NetworkBandwidthController::state_hash) digest.

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;

use unbound_engine_core::Blake3Hasher;

use crate::types::PPM_SCALE;

/// Default simulation tick rate in Hz used by [`TokenBucketConfig`].
pub const DEFAULT_TICK_RATE_HZ: u32 = 60;
/// Minimum permitted single-datagram MTU in bytes.
pub const MIN_MTU_BYTES: usize = 64;
/// Default single-datagram MTU in bytes (IPv4/IPv6 safe UDP payload ceiling).
pub const DEFAULT_MAX_MTU_BYTES: usize = 1200;
/// Maximum permitted single-datagram MTU in bytes (UDP max payload).
pub const MAX_ALLOWED_MTU_BYTES: usize = 65_507;
/// Default token bucket burst capacity in bytes.
pub const DEFAULT_BURST_CAP_BYTES: u64 = 4_800;
/// Default initial sending rate in bytes per second.
pub const DEFAULT_INITIAL_RATE_BYTES_PER_SEC: u64 = 64_000;
/// Default minimum sending rate floor in bytes per second.
pub const DEFAULT_MIN_RATE_BYTES_PER_SEC: u64 = 8_000;
/// Default maximum sending rate ceiling in bytes per second.
pub const DEFAULT_MAX_RATE_BYTES_PER_SEC: u64 = 512_000;
/// Default maximum number of packets buffered in [`PriorityPacketScheduler`].
pub const DEFAULT_MAX_QUEUE_PACKETS: usize = 1024;
/// Upper bound on queued packet capacity to prevent unbounded memory growth.
pub const MAX_ALLOWED_QUEUE_PACKETS: usize = 65_536;
/// Default maximum number of datagrams emitted in a single tick.
pub const DEFAULT_MAX_DATAGRAMS_PER_TICK: usize = 16;

/// Errors returned by bandwidth shaping, priority scheduling, or congestion control APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BandwidthControlError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    PayloadExceedsMtu {
        payload_bytes: usize,
        header_bytes: usize,
        max_mtu_bytes: usize,
    },
    QueueFull {
        priority: PacketPriority,
        capacity: usize,
    },
    InvalidSample {
        field: &'static str,
        reason: String,
    },
    SequenceOverflow,
}

impl fmt::Display for BandwidthControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid bandwidth control config field `{field}`: {reason}"
                )
            }
            Self::PayloadExceedsMtu {
                payload_bytes,
                header_bytes,
                max_mtu_bytes,
            } => write!(
                f,
                "packet wire size {} ({payload_bytes} payload + {header_bytes} framing) exceeds max MTU {max_mtu_bytes}",
                payload_bytes.saturating_add(*header_bytes)
            ),
            Self::QueueFull { priority, capacity } => write!(
                f,
                "priority packet scheduler queue is full (capacity={capacity}) while enqueuing {priority:?}"
            ),
            Self::InvalidSample { field, reason } => {
                write!(f, "invalid congestion sample field `{field}`: {reason}")
            }
            Self::SequenceOverflow => write!(f, "scheduler packet sequence counter overflowed u64"),
        }
    }
}

impl Error for BandwidthControlError {}

/// Configuration for [`TokenBucketShaper`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBucketConfig {
    /// Target egress rate in bytes per second.
    pub rate_bytes_per_sec: u64,
    /// Fixed simulation tick rate in Hz.
    pub tick_rate_hz: u32,
    /// Maximum accumulated burst allowance in bytes.
    pub burst_cap_bytes: u64,
    /// Maximum wire size of a single datagram in bytes.
    pub max_mtu_bytes: usize,
    /// Initial token balance at startup and after [`TokenBucketShaper::reset`].
    pub initial_tokens_bytes: u64,
}

impl Default for TokenBucketConfig {
    fn default() -> Self {
        Self {
            rate_bytes_per_sec: DEFAULT_INITIAL_RATE_BYTES_PER_SEC,
            tick_rate_hz: DEFAULT_TICK_RATE_HZ,
            burst_cap_bytes: DEFAULT_BURST_CAP_BYTES,
            max_mtu_bytes: DEFAULT_MAX_MTU_BYTES,
            initial_tokens_bytes: DEFAULT_MAX_MTU_BYTES as u64,
        }
    }
}

impl TokenBucketConfig {
    /// Validates all token bucket configuration invariants.
    pub fn validate(&self) -> Result<(), BandwidthControlError> {
        if self.rate_bytes_per_sec == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "rate_bytes_per_sec",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.tick_rate_hz == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "tick_rate_hz",
                reason: "must be >= 1".to_string(),
            });
        }
        if !(MIN_MTU_BYTES..=MAX_ALLOWED_MTU_BYTES).contains(&self.max_mtu_bytes) {
            return Err(BandwidthControlError::InvalidConfig {
                field: "max_mtu_bytes",
                reason: format!(
                    "must be in {MIN_MTU_BYTES}..={MAX_ALLOWED_MTU_BYTES}, got {}",
                    self.max_mtu_bytes
                ),
            });
        }
        if self.burst_cap_bytes < self.max_mtu_bytes as u64 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "burst_cap_bytes",
                reason: format!(
                    "must be >= max_mtu_bytes ({}), got {}",
                    self.max_mtu_bytes, self.burst_cap_bytes
                ),
            });
        }
        if self.initial_tokens_bytes > self.burst_cap_bytes {
            return Err(BandwidthControlError::InvalidConfig {
                field: "initial_tokens_bytes",
                reason: format!(
                    "must be <= burst_cap_bytes ({}), got {}",
                    self.burst_cap_bytes, self.initial_tokens_bytes
                ),
            });
        }
        Ok(())
    }
}

/// Deterministic integer token bucket shaper with exact fractional remainder carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucketShaper {
    config: TokenBucketConfig,
    current_rate_bytes_per_sec: u64,
    tokens_bytes: u64,
    refill_remainder: u64,
    total_granted_bytes: u64,
    total_consumed_bytes: u64,
    total_ticks: u64,
}

impl TokenBucketShaper {
    /// Creates a new validated [`TokenBucketShaper`].
    pub fn new(config: TokenBucketConfig) -> Result<Self, BandwidthControlError> {
        config.validate()?;
        Ok(Self {
            current_rate_bytes_per_sec: config.rate_bytes_per_sec,
            tokens_bytes: config.initial_tokens_bytes,
            refill_remainder: 0,
            total_granted_bytes: config.initial_tokens_bytes,
            total_consumed_bytes: 0,
            total_ticks: 0,
            config,
        })
    }

    /// Returns the immutable base configuration.
    #[must_use]
    pub const fn config(&self) -> TokenBucketConfig {
        self.config
    }

    /// Returns the active target egress rate in bytes per second.
    #[must_use]
    pub const fn current_rate_bytes_per_sec(&self) -> u64 {
        self.current_rate_bytes_per_sec
    }

    /// Returns the currently available send budget in bytes.
    #[must_use]
    pub const fn available_bytes(&self) -> u64 {
        self.tokens_bytes
    }

    /// Returns the configured maximum single-datagram MTU in bytes.
    #[must_use]
    pub const fn max_mtu_bytes(&self) -> usize {
        self.config.max_mtu_bytes
    }

    /// Returns the maximum bytes that can be placed into a single datagram right now.
    #[must_use]
    pub fn effective_mtu_budget(&self) -> usize {
        self.tokens_bytes.min(self.config.max_mtu_bytes as u64) as usize
    }

    /// Returns total effective budget granted since creation or last [`reset`](Self::reset).
    #[must_use]
    pub const fn total_granted_bytes(&self) -> u64 {
        self.total_granted_bytes
    }

    /// Returns total bytes consumed since creation or last [`reset`](Self::reset).
    #[must_use]
    pub const fn total_consumed_bytes(&self) -> u64 {
        self.total_consumed_bytes
    }

    /// Returns total refill ticks processed.
    #[must_use]
    pub const fn total_ticks(&self) -> u64 {
        self.total_ticks
    }

    /// Updates the active sending rate in bytes per second.
    pub fn set_rate_bytes_per_sec(
        &mut self,
        rate_bytes_per_sec: u64,
    ) -> Result<(), BandwidthControlError> {
        if rate_bytes_per_sec == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "rate_bytes_per_sec",
                reason: "must be >= 1".to_string(),
            });
        }
        self.current_rate_bytes_per_sec = rate_bytes_per_sec;
        Ok(())
    }

    /// Advances the shaper by one fixed tick, adding exact integer quota clamped to `burst_cap_bytes`.
    ///
    /// Returns the net number of bytes actually added to the bucket this tick.
    pub fn refill_tick(&mut self) -> u64 {
        let hz = u128::from(self.config.tick_rate_hz);
        let numerator = u128::from(self.current_rate_bytes_per_sec)
            .saturating_add(u128::from(self.refill_remainder));
        let whole_bytes = (numerator / hz) as u64;
        self.refill_remainder = (numerator % hz) as u64;

        let prev = self.tokens_bytes;
        self.tokens_bytes = prev
            .saturating_add(whole_bytes)
            .min(self.config.burst_cap_bytes);
        let added = self.tokens_bytes.saturating_sub(prev);
        self.total_granted_bytes = self.total_granted_bytes.saturating_add(added);
        self.total_ticks = self.total_ticks.saturating_add(1);
        added
    }

    /// Returns `true` if a single datagram of `datagram_bytes` fits both MTU and available tokens.
    #[must_use]
    pub fn can_send_datagram(&self, datagram_bytes: usize) -> bool {
        datagram_bytes <= self.config.max_mtu_bytes && (datagram_bytes as u64) <= self.tokens_bytes
    }

    /// Attempts to consume budget for one datagram (enforcing `<= max_mtu_bytes`).
    pub fn try_consume_datagram(&mut self, datagram_bytes: usize) -> bool {
        if !self.can_send_datagram(datagram_bytes) {
            return false;
        }
        let cost = datagram_bytes as u64;
        self.tokens_bytes -= cost;
        self.total_consumed_bytes = self.total_consumed_bytes.saturating_add(cost);
        true
    }

    /// Resets runtime state to initial configuration for PIE isolation.
    pub fn reset(&mut self) {
        self.current_rate_bytes_per_sec = self.config.rate_bytes_per_sec;
        self.tokens_bytes = self.config.initial_tokens_bytes;
        self.refill_remainder = 0;
        self.total_granted_bytes = self.config.initial_tokens_bytes;
        self.total_consumed_bytes = 0;
        self.total_ticks = 0;
    }

    /// Computes a deterministic BLAKE3 digest of the shaper's complete state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound-net-token-bucket-v1");
        hasher.write_u64(self.config.rate_bytes_per_sec);
        hasher.write_u32(self.config.tick_rate_hz);
        hasher.write_u64(self.config.burst_cap_bytes);
        hasher.write_u64(self.config.max_mtu_bytes as u64);
        hasher.write_u64(self.config.initial_tokens_bytes);
        hasher.write_u64(self.current_rate_bytes_per_sec);
        hasher.write_u64(self.tokens_bytes);
        hasher.write_u64(self.refill_remainder);
        hasher.write_u64(self.total_granted_bytes);
        hasher.write_u64(self.total_consumed_bytes);
        hasher.write_u64(self.total_ticks);
        hasher.finalize()
    }
}

/// Logical traffic priority tier for packet scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PacketPriority {
    /// Best-effort telemetry, cosmetic hints, or droppable updates.
    Unreliable = 0,
    /// Periodic entity/world state delta snapshots.
    StateDelta = 1,
    /// Reliable gameplay events and RPC messages.
    Reliable = 2,
    /// Latency-critical input frames, handshakes, and control signals.
    Critical = 3,
}

impl PacketPriority {
    #[must_use]
    const fn tag(self) -> u8 {
        self as u8
    }
}

/// Base integer priority weights assigned to each [`PacketPriority`] tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityWeights {
    pub critical: u64,
    pub reliable: u64,
    pub state_delta: u64,
    pub unreliable: u64,
}

impl Default for PriorityWeights {
    fn default() -> Self {
        Self {
            critical: 400,
            reliable: 300,
            state_delta: 200,
            unreliable: 100,
        }
    }
}

impl PriorityWeights {
    /// Returns the base weight for the given priority tier.
    #[must_use]
    pub const fn weight_for(self, priority: PacketPriority) -> u64 {
        match priority {
            PacketPriority::Critical => self.critical,
            PacketPriority::Reliable => self.reliable,
            PacketPriority::StateDelta => self.state_delta,
            PacketPriority::Unreliable => self.unreliable,
        }
    }

    /// Validates strict monotonicity (`critical > reliable > state_delta > unreliable > 0`).
    pub fn validate(&self) -> Result<(), BandwidthControlError> {
        if self.unreliable == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "weights.unreliable",
                reason: "must be >= 1".to_string(),
            });
        }
        if !(self.critical > self.reliable
            && self.reliable > self.state_delta
            && self.state_delta > self.unreliable)
        {
            return Err(BandwidthControlError::InvalidConfig {
                field: "weights",
                reason: format!(
                    "must satisfy critical ({}) > reliable ({}) > state_delta ({}) > unreliable ({})",
                    self.critical, self.reliable, self.state_delta, self.unreliable
                ),
            });
        }
        Ok(())
    }
}

/// Configuration for [`PriorityPacketScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrioritySchedulerConfig {
    /// Maximum number of packets retained across all channels.
    pub max_queue_packets: usize,
    /// Maximum number of datagrams emitted in a single tick.
    pub max_datagrams_per_tick: usize,
    /// Fixed per-datagram wire header overhead in bytes.
    pub datagram_header_bytes: usize,
    /// Fixed per-packet wire framing overhead in bytes.
    pub packet_header_bytes: usize,
    /// Aging bonus added per waited tick to prevent lower-priority starvation.
    pub aging_weight_per_tick: u64,
    /// Upper cap on the aging bonus accumulated by any single packet.
    pub max_aging_bonus: u64,
    /// Base weights for each priority tier.
    pub weights: PriorityWeights,
}

impl Default for PrioritySchedulerConfig {
    fn default() -> Self {
        Self {
            max_queue_packets: DEFAULT_MAX_QUEUE_PACKETS,
            max_datagrams_per_tick: DEFAULT_MAX_DATAGRAMS_PER_TICK,
            datagram_header_bytes: 0,
            packet_header_bytes: 0,
            aging_weight_per_tick: 25,
            max_aging_bonus: 500,
            weights: PriorityWeights::default(),
        }
    }
}

impl PrioritySchedulerConfig {
    /// Validates scheduler bounds and weight ordering.
    pub fn validate(&self) -> Result<(), BandwidthControlError> {
        if !(1..=MAX_ALLOWED_QUEUE_PACKETS).contains(&self.max_queue_packets) {
            return Err(BandwidthControlError::InvalidConfig {
                field: "max_queue_packets",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_QUEUE_PACKETS}, got {}",
                    self.max_queue_packets
                ),
            });
        }
        if self.max_datagrams_per_tick == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "max_datagrams_per_tick",
                reason: "must be >= 1".to_string(),
            });
        }
        self.weights.validate()?;
        Ok(())
    }
}

/// Packet submission request accepted by [`PriorityPacketScheduler::enqueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketRequest {
    /// Stable logical channel identifier used for deterministic tie-breaking.
    pub channel_id: u16,
    /// Traffic priority tier.
    pub priority: PacketPriority,
    /// Opaque packet payload bytes.
    pub payload: Vec<u8>,
    /// Optional expiration TTL in ticks; packets older than this are dropped before dispatch.
    pub max_age_ticks: Option<u64>,
}

impl PacketRequest {
    /// Convenience constructor for a packet without TTL expiration.
    #[must_use]
    pub fn new(channel_id: u16, priority: PacketPriority, payload: Vec<u8>) -> Self {
        Self {
            channel_id,
            priority,
            payload,
            max_age_ticks: None,
        }
    }

    /// Attaches a deterministic TTL in ticks to this packet request.
    #[must_use]
    pub const fn with_max_age_ticks(mut self, max_age_ticks: u64) -> Self {
        self.max_age_ticks = Some(max_age_ticks);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueuedPacket {
    sequence: u64,
    enqueue_tick: u64,
    channel_id: u16,
    priority: PacketPriority,
    payload: Vec<u8>,
    max_age_ticks: Option<u64>,
}

/// A single packet slice packed inside a [`DatagramFrame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledPacketSlice {
    pub channel_id: u16,
    pub sequence: u64,
    pub priority: PacketPriority,
    pub enqueue_tick: u64,
    pub effective_score: u64,
    pub wire_bytes: usize,
    pub payload: Vec<u8>,
}

/// A single MTU-bounded datagram assembled for one tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatagramFrame {
    pub frame_index: usize,
    pub total_wire_bytes: usize,
    pub packets: Vec<ScheduledPacketSlice>,
}

/// Output of one scheduling tick from [`PriorityPacketScheduler::schedule_tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledBatch {
    pub tick: u64,
    pub datagrams: Vec<DatagramFrame>,
    pub total_wire_bytes: usize,
    pub total_packets: usize,
    pub expired_dropped: u64,
    pub remaining_budget_bytes: u64,
}

/// Deterministic multi-priority packet scheduler with anti-starvation aging and MTU packing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityPacketScheduler {
    config: PrioritySchedulerConfig,
    queue: Vec<QueuedPacket>,
    next_sequence: u64,
    total_enqueued_packets: u64,
    total_sent_packets: u64,
    total_sent_datagrams: u64,
    total_sent_bytes: u64,
    dropped_queue_full: u64,
    dropped_expired: u64,
    dropped_oversized: u64,
}

impl PriorityPacketScheduler {
    /// Creates a new validated [`PriorityPacketScheduler`].
    pub fn new(config: PrioritySchedulerConfig) -> Result<Self, BandwidthControlError> {
        config.validate()?;
        Ok(Self {
            config,
            queue: Vec::new(),
            next_sequence: 0,
            total_enqueued_packets: 0,
            total_sent_packets: 0,
            total_sent_datagrams: 0,
            total_sent_bytes: 0,
            dropped_queue_full: 0,
            dropped_expired: 0,
            dropped_oversized: 0,
        })
    }

    /// Returns the scheduler configuration.
    #[must_use]
    pub const fn config(&self) -> PrioritySchedulerConfig {
        self.config
    }

    /// Returns the number of packets currently buffered.
    #[must_use]
    pub fn queued_packets(&self) -> usize {
        self.queue.len()
    }

    /// Returns the sum of payload bytes currently buffered.
    #[must_use]
    pub fn queued_payload_bytes(&self) -> usize {
        self.queue.iter().map(|pkt| pkt.payload.len()).sum()
    }

    /// Returns total packets accepted into the queue.
    #[must_use]
    pub const fn total_enqueued_packets(&self) -> u64 {
        self.total_enqueued_packets
    }

    /// Returns total packets dispatched across all ticks.
    #[must_use]
    pub const fn total_sent_packets(&self) -> u64 {
        self.total_sent_packets
    }

    /// Returns total datagrams dispatched across all ticks.
    #[must_use]
    pub const fn total_sent_datagrams(&self) -> u64 {
        self.total_sent_datagrams
    }

    /// Returns total wire bytes dispatched across all ticks.
    #[must_use]
    pub const fn total_sent_bytes(&self) -> u64 {
        self.total_sent_bytes
    }

    /// Returns total packets dropped due to queue capacity exhaustion.
    #[must_use]
    pub const fn dropped_queue_full(&self) -> u64 {
        self.dropped_queue_full
    }

    /// Returns total packets dropped due to TTL expiration.
    #[must_use]
    pub const fn dropped_expired(&self) -> u64 {
        self.dropped_expired
    }

    /// Returns total packets rejected for exceeding the configured MTU ceiling.
    #[must_use]
    pub const fn dropped_oversized(&self) -> u64 {
        self.dropped_oversized
    }

    /// Returns total dropped packets across all drop causes.
    #[must_use]
    pub const fn total_dropped_packets(&self) -> u64 {
        self.dropped_queue_full
            .saturating_add(self.dropped_expired)
            .saturating_add(self.dropped_oversized)
    }

    /// Computes the deterministic effective priority score (base weight + capped aging bonus).
    #[must_use]
    pub fn effective_score(
        &self,
        priority: PacketPriority,
        enqueue_tick: u64,
        current_tick: u64,
    ) -> u64 {
        let base = self.config.weights.weight_for(priority);
        let age_ticks = current_tick.saturating_sub(enqueue_tick);
        let bonus = age_ticks
            .saturating_mul(self.config.aging_weight_per_tick)
            .min(self.config.max_aging_bonus);
        base.saturating_add(bonus)
    }

    /// Enqueues a packet validated against `max_mtu_bytes` and queue capacity.
    ///
    /// Returns the assigned monotonic packet sequence number.
    pub fn enqueue(
        &mut self,
        current_tick: u64,
        request: PacketRequest,
        max_mtu_bytes: usize,
    ) -> Result<u64, BandwidthControlError> {
        let framing = self
            .config
            .datagram_header_bytes
            .saturating_add(self.config.packet_header_bytes);
        let min_datagram_bytes = framing.saturating_add(request.payload.len());
        if min_datagram_bytes > max_mtu_bytes {
            self.dropped_oversized = self.dropped_oversized.saturating_add(1);
            return Err(BandwidthControlError::PayloadExceedsMtu {
                payload_bytes: request.payload.len(),
                header_bytes: framing,
                max_mtu_bytes,
            });
        }
        if self.queue.len() >= self.config.max_queue_packets {
            self.dropped_queue_full = self.dropped_queue_full.saturating_add(1);
            return Err(BandwidthControlError::QueueFull {
                priority: request.priority,
                capacity: self.config.max_queue_packets,
            });
        }
        let seq = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(BandwidthControlError::SequenceOverflow)?;

        self.queue.push(QueuedPacket {
            sequence: seq,
            enqueue_tick: current_tick,
            channel_id: request.channel_id,
            priority: request.priority,
            payload: request.payload,
            max_age_ticks: request.max_age_ticks,
        });
        self.total_enqueued_packets = self.total_enqueued_packets.saturating_add(1);
        Ok(seq)
    }

    /// Schedules and packs queued packets into MTU-bounded datagrams using `shaper`'s token budget.
    pub fn schedule_tick(
        &mut self,
        current_tick: u64,
        shaper: &mut TokenBucketShaper,
    ) -> ScheduledBatch {
        let mut expired_dropped = 0_u64;
        self.queue.retain(|pkt| {
            if let Some(ttl) = pkt.max_age_ticks
                && current_tick.saturating_sub(pkt.enqueue_tick) > ttl
            {
                expired_dropped = expired_dropped.saturating_add(1);
                return false;
            }
            true
        });
        self.dropped_expired = self.dropped_expired.saturating_add(expired_dropped);

        if self.queue.is_empty() || shaper.available_bytes() == 0 {
            return ScheduledBatch {
                tick: current_tick,
                datagrams: Vec::new(),
                total_wire_bytes: 0,
                total_packets: 0,
                expired_dropped,
                remaining_budget_bytes: shaper.available_bytes(),
            };
        }

        // Build deterministic candidate ordering:
        // 1. effective_score DESC
        // 2. priority tier DESC
        // 3. enqueue_tick ASC
        // 4. channel_id ASC
        // 5. sequence ASC
        let mut order: Vec<(usize, u64)> = self
            .queue
            .iter()
            .enumerate()
            .map(|(idx, pkt)| {
                (
                    idx,
                    self.effective_score(pkt.priority, pkt.enqueue_tick, current_tick),
                )
            })
            .collect();

        order.sort_by(|&(idx_a, score_a), &(idx_b, score_b)| {
            let a = &self.queue[idx_a];
            let b = &self.queue[idx_b];
            score_b
                .cmp(&score_a)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.enqueue_tick.cmp(&b.enqueue_tick))
                .then_with(|| a.channel_id.cmp(&b.channel_id))
                .then_with(|| a.sequence.cmp(&b.sequence))
        });

        let max_mtu = shaper.max_mtu_bytes();
        let dg_header = self.config.datagram_header_bytes;
        let pkt_header = self.config.packet_header_bytes;

        let mut selected_flags = vec![false; self.queue.len()];
        let mut datagrams: Vec<DatagramFrame> = Vec::new();
        let mut total_wire_bytes = 0_usize;
        let mut total_packets = 0_usize;

        for frame_index in 0..self.config.max_datagrams_per_tick {
            let available_budget = shaper.available_bytes();
            let frame_limit = (available_budget.min(max_mtu as u64)) as usize;
            if frame_limit <= dg_header {
                break;
            }

            let mut frame_bytes = dg_header;
            let mut frame_picks: Vec<(usize, u64, usize)> = Vec::new();

            for &(idx, score) in &order {
                if selected_flags[idx] {
                    continue;
                }
                let pkt = &self.queue[idx];
                let pkt_wire = pkt_header.saturating_add(pkt.payload.len());
                if frame_bytes.saturating_add(pkt_wire) <= frame_limit {
                    frame_bytes = frame_bytes.saturating_add(pkt_wire);
                    selected_flags[idx] = true;
                    frame_picks.push((idx, score, pkt_wire));
                }
            }

            if frame_picks.is_empty() {
                break;
            }

            let consumed = shaper.try_consume_datagram(frame_bytes);
            debug_assert!(consumed, "frame_bytes was bounded by frame_limit");

            let mut packets = Vec::with_capacity(frame_picks.len());
            for (idx, score, pkt_wire) in frame_picks {
                let pkt = &self.queue[idx];
                packets.push(ScheduledPacketSlice {
                    channel_id: pkt.channel_id,
                    sequence: pkt.sequence,
                    priority: pkt.priority,
                    enqueue_tick: pkt.enqueue_tick,
                    effective_score: score,
                    wire_bytes: pkt_wire,
                    payload: pkt.payload.clone(),
                });
            }

            total_wire_bytes = total_wire_bytes.saturating_add(frame_bytes);
            total_packets = total_packets.saturating_add(packets.len());
            datagrams.push(DatagramFrame {
                frame_index,
                total_wire_bytes: frame_bytes,
                packets,
            });
        }

        if total_packets > 0 {
            let mut idx = 0_usize;
            self.queue.retain(|_| {
                let keep = !selected_flags[idx];
                idx += 1;
                keep
            });
            self.total_sent_packets = self.total_sent_packets.saturating_add(total_packets as u64);
            self.total_sent_datagrams = self
                .total_sent_datagrams
                .saturating_add(datagrams.len() as u64);
            self.total_sent_bytes = self
                .total_sent_bytes
                .saturating_add(total_wire_bytes as u64);
        }

        ScheduledBatch {
            tick: current_tick,
            datagrams,
            total_wire_bytes,
            total_packets,
            expired_dropped,
            remaining_budget_bytes: shaper.available_bytes(),
        }
    }

    /// Resets queued packets and all counters for PIE isolation.
    pub fn reset(&mut self) {
        self.queue.clear();
        self.next_sequence = 0;
        self.total_enqueued_packets = 0;
        self.total_sent_packets = 0;
        self.total_sent_datagrams = 0;
        self.total_sent_bytes = 0;
        self.dropped_queue_full = 0;
        self.dropped_expired = 0;
        self.dropped_oversized = 0;
    }

    /// Computes a deterministic BLAKE3 digest of scheduler configuration, queue, and counters.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound-net-priority-scheduler-v1");
        hasher.write_u64(self.config.max_queue_packets as u64);
        hasher.write_u64(self.config.max_datagrams_per_tick as u64);
        hasher.write_u64(self.config.datagram_header_bytes as u64);
        hasher.write_u64(self.config.packet_header_bytes as u64);
        hasher.write_u64(self.config.aging_weight_per_tick);
        hasher.write_u64(self.config.max_aging_bonus);
        hasher.write_u64(self.config.weights.critical);
        hasher.write_u64(self.config.weights.reliable);
        hasher.write_u64(self.config.weights.state_delta);
        hasher.write_u64(self.config.weights.unreliable);
        hasher.write_u64(self.next_sequence);
        hasher.write_u64(self.total_enqueued_packets);
        hasher.write_u64(self.total_sent_packets);
        hasher.write_u64(self.total_sent_datagrams);
        hasher.write_u64(self.total_sent_bytes);
        hasher.write_u64(self.dropped_queue_full);
        hasher.write_u64(self.dropped_expired);
        hasher.write_u64(self.dropped_oversized);
        hasher.write_u64(self.queue.len() as u64);
        for pkt in &self.queue {
            hasher.write_u64(pkt.sequence);
            hasher.write_u64(pkt.enqueue_tick);
            hasher.write_u32(u32::from(pkt.channel_id));
            hasher.write_bytes(&[pkt.priority.tag()]);
            match pkt.max_age_ticks {
                Some(ttl) => {
                    hasher.write_bytes(&[1]);
                    hasher.write_u64(ttl);
                }
                None => hasher.write_bytes(&[0]),
            }
            hasher.write_u64(pkt.payload.len() as u64);
            hasher.write_bytes(&pkt.payload);
        }
        hasher.finalize()
    }
}

/// Congestion severity level computed by [`CongestionController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CongestionLevel {
    Clear = 0,
    Elevated = 1,
    Congested = 2,
    Severe = 3,
}

impl CongestionLevel {
    #[must_use]
    const fn tag(self) -> u8 {
        self as u8
    }
}

/// Configuration for the deterministic AIMD [`CongestionController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionConfig {
    /// Minimum target egress rate floor in bytes per second.
    pub min_rate_bytes_per_sec: u64,
    /// Maximum target egress rate ceiling in bytes per second.
    pub max_rate_bytes_per_sec: u64,
    /// Initial target egress rate in bytes per second.
    pub initial_rate_bytes_per_sec: u64,
    /// Additive rate increase per clear sample outside cooldown (bytes per second).
    pub additive_increase_bytes_per_sec: u64,
    /// Multiplicative retention factor in ppm on [`CongestionLevel::Congested`] (e.g. 750_000 = 75%).
    pub congested_decrease_ppm: u32,
    /// Multiplicative retention factor in ppm on [`CongestionLevel::Severe`] (e.g. 500_000 = 50%).
    pub severe_decrease_ppm: u32,
    /// Packet loss threshold (ppm) for [`CongestionLevel::Elevated`].
    pub elevated_loss_ppm: u32,
    /// Packet loss threshold (ppm) for [`CongestionLevel::Congested`].
    pub congested_loss_ppm: u32,
    /// Packet loss threshold (ppm) for [`CongestionLevel::Severe`].
    pub severe_loss_ppm: u32,
    /// RTT jitter threshold (microseconds) for [`CongestionLevel::Elevated`].
    pub elevated_jitter_us: u64,
    /// RTT jitter threshold (microseconds) for [`CongestionLevel::Congested`].
    pub congested_jitter_us: u64,
    /// RTT jitter threshold (microseconds) for [`CongestionLevel::Severe`].
    pub severe_jitter_us: u64,
    /// Sliding window length for RTT jitter trend detection.
    pub jitter_trend_window: usize,
    /// Minimum upward delta (microseconds) across the jitter window to flag a rising trend.
    pub jitter_rising_delta_us: u64,
    /// Recovery cooldown duration in ticks after a multiplicative backoff.
    pub recovery_cooldown_ticks: u64,
    /// Integer EWMA smoothing factor in ppm (`1..=PPM_SCALE`).
    pub ewma_alpha_ppm: u32,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            min_rate_bytes_per_sec: DEFAULT_MIN_RATE_BYTES_PER_SEC,
            max_rate_bytes_per_sec: DEFAULT_MAX_RATE_BYTES_PER_SEC,
            initial_rate_bytes_per_sec: DEFAULT_INITIAL_RATE_BYTES_PER_SEC,
            additive_increase_bytes_per_sec: 4_000,
            congested_decrease_ppm: 750_000,
            severe_decrease_ppm: 500_000,
            elevated_loss_ppm: 10_000,
            congested_loss_ppm: 30_000,
            severe_loss_ppm: 100_000,
            elevated_jitter_us: 15_000,
            congested_jitter_us: 35_000,
            severe_jitter_us: 80_000,
            jitter_trend_window: 4,
            jitter_rising_delta_us: 10_000,
            recovery_cooldown_ticks: 15,
            ewma_alpha_ppm: 250_000,
        }
    }
}

impl CongestionConfig {
    /// Validates all AIMD, threshold, and window invariants.
    pub fn validate(&self) -> Result<(), BandwidthControlError> {
        if self.min_rate_bytes_per_sec == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "min_rate_bytes_per_sec",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.max_rate_bytes_per_sec < self.min_rate_bytes_per_sec {
            return Err(BandwidthControlError::InvalidConfig {
                field: "max_rate_bytes_per_sec",
                reason: format!(
                    "must be >= min_rate_bytes_per_sec ({}), got {}",
                    self.min_rate_bytes_per_sec, self.max_rate_bytes_per_sec
                ),
            });
        }
        if !(self.min_rate_bytes_per_sec..=self.max_rate_bytes_per_sec)
            .contains(&self.initial_rate_bytes_per_sec)
        {
            return Err(BandwidthControlError::InvalidConfig {
                field: "initial_rate_bytes_per_sec",
                reason: format!(
                    "must be in {}..={}, got {}",
                    self.min_rate_bytes_per_sec,
                    self.max_rate_bytes_per_sec,
                    self.initial_rate_bytes_per_sec
                ),
            });
        }
        if self.additive_increase_bytes_per_sec == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "additive_increase_bytes_per_sec",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.congested_decrease_ppm == 0 || self.congested_decrease_ppm >= PPM_SCALE {
            return Err(BandwidthControlError::InvalidConfig {
                field: "congested_decrease_ppm",
                reason: format!(
                    "must be in 1..{PPM_SCALE}, got {}",
                    self.congested_decrease_ppm
                ),
            });
        }
        if self.severe_decrease_ppm == 0 || self.severe_decrease_ppm > self.congested_decrease_ppm {
            return Err(BandwidthControlError::InvalidConfig {
                field: "severe_decrease_ppm",
                reason: format!(
                    "must be in 1..={}, got {}",
                    self.congested_decrease_ppm, self.severe_decrease_ppm
                ),
            });
        }
        if self.elevated_loss_ppm == 0
            || !(self.elevated_loss_ppm < self.congested_loss_ppm
                && self.congested_loss_ppm < self.severe_loss_ppm
                && self.severe_loss_ppm <= PPM_SCALE)
        {
            return Err(BandwidthControlError::InvalidConfig {
                field: "loss_thresholds",
                reason: format!(
                    "must satisfy 0 < elevated ({}) < congested ({}) < severe ({}) <= {PPM_SCALE}",
                    self.elevated_loss_ppm, self.congested_loss_ppm, self.severe_loss_ppm
                ),
            });
        }
        if self.elevated_jitter_us == 0
            || !(self.elevated_jitter_us < self.congested_jitter_us
                && self.congested_jitter_us < self.severe_jitter_us)
        {
            return Err(BandwidthControlError::InvalidConfig {
                field: "jitter_thresholds",
                reason: format!(
                    "must satisfy 0 < elevated ({}) < congested ({}) < severe ({})",
                    self.elevated_jitter_us, self.congested_jitter_us, self.severe_jitter_us
                ),
            });
        }
        if !(2..=64).contains(&self.jitter_trend_window) {
            return Err(BandwidthControlError::InvalidConfig {
                field: "jitter_trend_window",
                reason: format!("must be in 2..=64, got {}", self.jitter_trend_window),
            });
        }
        if self.jitter_rising_delta_us == 0 {
            return Err(BandwidthControlError::InvalidConfig {
                field: "jitter_rising_delta_us",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.ewma_alpha_ppm == 0 || self.ewma_alpha_ppm > PPM_SCALE {
            return Err(BandwidthControlError::InvalidConfig {
                field: "ewma_alpha_ppm",
                reason: format!("must be in 1..={PPM_SCALE}, got {}", self.ewma_alpha_ppm),
            });
        }
        Ok(())
    }
}

/// Network link observation sample fed into [`CongestionController::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionSample {
    /// Monotonic simulation tick at which this observation was recorded.
    pub tick: u64,
    /// Observed packet loss rate in parts per million (`0..=PPM_SCALE`).
    pub loss_rate_ppm: u32,
    /// Observed round-trip time in microseconds.
    pub rtt_us: u64,
    /// Observed RTT jitter in microseconds.
    pub rtt_jitter_us: u64,
}

/// Deterministic decision emitted by [`CongestionController::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionDecision {
    pub tick: u64,
    pub level: CongestionLevel,
    pub previous_rate_bytes_per_sec: u64,
    pub new_rate_bytes_per_sec: u64,
    pub backoff_triggered: bool,
    pub additive_increase_applied: bool,
    pub in_recovery_cooldown: bool,
    pub cooldown_remaining_ticks: u64,
    pub jitter_trend_rising: bool,
    pub smoothed_loss_ppm: u32,
    pub smoothed_jitter_us: u64,
}

/// Deterministic AIMD congestion controller with RTT jitter trend detection and recovery cooldown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CongestionController {
    config: CongestionConfig,
    current_rate_bytes_per_sec: u64,
    level: CongestionLevel,
    smoothed_loss_ppm: u32,
    smoothed_jitter_us: u64,
    last_rtt_us: u64,
    jitter_history: VecDeque<u64>,
    cooldown_until_tick: u64,
    last_sample_tick: Option<u64>,
    sample_count: u64,
    backoff_count: u64,
    recovery_increase_count: u64,
}

impl CongestionController {
    /// Creates a new validated [`CongestionController`].
    pub fn new(config: CongestionConfig) -> Result<Self, BandwidthControlError> {
        config.validate()?;
        Ok(Self {
            current_rate_bytes_per_sec: config.initial_rate_bytes_per_sec,
            level: CongestionLevel::Clear,
            smoothed_loss_ppm: 0,
            smoothed_jitter_us: 0,
            last_rtt_us: 0,
            jitter_history: VecDeque::with_capacity(config.jitter_trend_window),
            cooldown_until_tick: 0,
            last_sample_tick: None,
            sample_count: 0,
            backoff_count: 0,
            recovery_increase_count: 0,
            config,
        })
    }

    /// Returns the controller configuration.
    #[must_use]
    pub const fn config(&self) -> CongestionConfig {
        self.config
    }

    /// Returns the active target egress rate in bytes per second.
    #[must_use]
    pub const fn current_rate_bytes_per_sec(&self) -> u64 {
        self.current_rate_bytes_per_sec
    }

    /// Returns the current congestion level.
    #[must_use]
    pub const fn level(&self) -> CongestionLevel {
        self.level
    }

    /// Returns the smoothed packet loss rate in ppm.
    #[must_use]
    pub const fn smoothed_loss_ppm(&self) -> u32 {
        self.smoothed_loss_ppm
    }

    /// Returns the smoothed RTT jitter in microseconds.
    #[must_use]
    pub const fn smoothed_jitter_us(&self) -> u64 {
        self.smoothed_jitter_us
    }

    /// Returns total multiplicative backoff events executed.
    #[must_use]
    pub const fn backoff_count(&self) -> u64 {
        self.backoff_count
    }

    /// Returns total additive recovery increases executed.
    #[must_use]
    pub const fn recovery_increase_count(&self) -> u64 {
        self.recovery_increase_count
    }

    /// Returns remaining recovery cooldown ticks at `current_tick`.
    #[must_use]
    pub const fn cooldown_remaining_ticks(&self, current_tick: u64) -> u64 {
        self.cooldown_until_tick.saturating_sub(current_tick)
    }

    /// Returns `true` if the controller is currently inside a recovery cooldown window.
    #[must_use]
    pub const fn is_in_recovery_cooldown(&self, current_tick: u64) -> bool {
        current_tick < self.cooldown_until_tick
    }

    /// Processes a new link telemetry sample and updates rate/level via deterministic AIMD.
    pub fn observe(
        &mut self,
        sample: CongestionSample,
    ) -> Result<CongestionDecision, BandwidthControlError> {
        if sample.loss_rate_ppm > PPM_SCALE {
            return Err(BandwidthControlError::InvalidSample {
                field: "loss_rate_ppm",
                reason: format!("must be in 0..={PPM_SCALE}, got {}", sample.loss_rate_ppm),
            });
        }
        if let Some(prev_tick) = self.last_sample_tick
            && sample.tick < prev_tick
        {
            return Err(BandwidthControlError::InvalidSample {
                field: "tick",
                reason: format!(
                    "must be monotonic (>= previous tick {prev_tick}), got {}",
                    sample.tick
                ),
            });
        }

        if self.sample_count == 0 {
            self.smoothed_loss_ppm = sample.loss_rate_ppm;
            self.smoothed_jitter_us = sample.rtt_jitter_us;
        } else {
            self.smoothed_loss_ppm = ewma_u64(
                u64::from(self.smoothed_loss_ppm),
                u64::from(sample.loss_rate_ppm),
                self.config.ewma_alpha_ppm,
            )
            .min(u64::from(PPM_SCALE)) as u32;
            self.smoothed_jitter_us = ewma_u64(
                self.smoothed_jitter_us,
                sample.rtt_jitter_us,
                self.config.ewma_alpha_ppm,
            );
        }

        if self.jitter_history.len() == self.config.jitter_trend_window {
            self.jitter_history.pop_front();
        }
        self.jitter_history.push_back(sample.rtt_jitter_us);
        self.last_rtt_us = sample.rtt_us;
        self.last_sample_tick = Some(sample.tick);
        self.sample_count = self.sample_count.saturating_add(1);

        let jitter_trend_rising = self.is_jitter_trend_rising();
        let prev_level = self.level;
        let new_level = self.classify_level(sample, jitter_trend_rising);
        self.level = new_level;

        let previous_rate = self.current_rate_bytes_per_sec;
        let was_in_cooldown = sample.tick < self.cooldown_until_tick;
        let mut backoff_triggered = false;
        let mut additive_increase_applied = false;

        match new_level {
            CongestionLevel::Severe => {
                // Allow immediate escalation to Severe even during a milder cooldown.
                if !was_in_cooldown || prev_level != CongestionLevel::Severe {
                    let decreased = scale_rate_ppm(previous_rate, self.config.severe_decrease_ppm)
                        .max(self.config.min_rate_bytes_per_sec);
                    self.current_rate_bytes_per_sec = decreased;
                    self.cooldown_until_tick = sample
                        .tick
                        .saturating_add(self.config.recovery_cooldown_ticks);
                    self.backoff_count = self.backoff_count.saturating_add(1);
                    backoff_triggered = true;
                }
            }
            CongestionLevel::Congested => {
                if !was_in_cooldown {
                    let decreased =
                        scale_rate_ppm(previous_rate, self.config.congested_decrease_ppm)
                            .max(self.config.min_rate_bytes_per_sec);
                    self.current_rate_bytes_per_sec = decreased;
                    self.cooldown_until_tick = sample
                        .tick
                        .saturating_add(self.config.recovery_cooldown_ticks);
                    self.backoff_count = self.backoff_count.saturating_add(1);
                    backoff_triggered = true;
                }
            }
            CongestionLevel::Elevated => {
                // Hold steady when link pressure is elevated.
            }
            CongestionLevel::Clear => {
                if !was_in_cooldown {
                    let increased = previous_rate
                        .saturating_add(self.config.additive_increase_bytes_per_sec)
                        .min(self.config.max_rate_bytes_per_sec);
                    if increased > previous_rate {
                        self.current_rate_bytes_per_sec = increased;
                        self.recovery_increase_count =
                            self.recovery_increase_count.saturating_add(1);
                        additive_increase_applied = true;
                    }
                }
            }
        }

        let cooldown_remaining = self.cooldown_remaining_ticks(sample.tick);
        Ok(CongestionDecision {
            tick: sample.tick,
            level: new_level,
            previous_rate_bytes_per_sec: previous_rate,
            new_rate_bytes_per_sec: self.current_rate_bytes_per_sec,
            backoff_triggered,
            additive_increase_applied,
            in_recovery_cooldown: cooldown_remaining > 0,
            cooldown_remaining_ticks: cooldown_remaining,
            jitter_trend_rising,
            smoothed_loss_ppm: self.smoothed_loss_ppm,
            smoothed_jitter_us: self.smoothed_jitter_us,
        })
    }

    fn is_jitter_trend_rising(&self) -> bool {
        if self.jitter_history.len() < 2 {
            return false;
        }
        let first = self.jitter_history.front().copied().unwrap_or(0);
        let last = self.jitter_history.back().copied().unwrap_or(0);
        if last < first.saturating_add(self.config.jitter_rising_delta_us) {
            return false;
        }
        // Confirm non-regressing trend: at least half of adjacent steps are non-decreasing
        // and the latest sample is strictly above the preceding sample.
        let mut rising_steps = 0_usize;
        let mut falling_steps = 0_usize;
        let mut prev = first;
        for &val in self.jitter_history.iter().skip(1) {
            match val.cmp(&prev) {
                Ordering::Greater => rising_steps += 1,
                Ordering::Less => falling_steps += 1,
                Ordering::Equal => {}
            }
            prev = val;
        }
        rising_steps > falling_steps
    }

    fn classify_level(
        &self,
        sample: CongestionSample,
        jitter_trend_rising: bool,
    ) -> CongestionLevel {
        if sample.loss_rate_ppm >= self.config.severe_loss_ppm
            || self.smoothed_loss_ppm >= self.config.severe_loss_ppm
            || sample.rtt_jitter_us >= self.config.severe_jitter_us
        {
            return CongestionLevel::Severe;
        }
        if sample.loss_rate_ppm >= self.config.congested_loss_ppm
            || self.smoothed_loss_ppm >= self.config.congested_loss_ppm
            || sample.rtt_jitter_us >= self.config.congested_jitter_us
            || (jitter_trend_rising && sample.rtt_jitter_us >= self.config.elevated_jitter_us)
        {
            return CongestionLevel::Congested;
        }
        if sample.loss_rate_ppm >= self.config.elevated_loss_ppm
            || self.smoothed_loss_ppm >= self.config.elevated_loss_ppm
            || sample.rtt_jitter_us >= self.config.elevated_jitter_us
            || jitter_trend_rising
        {
            return CongestionLevel::Elevated;
        }
        CongestionLevel::Clear
    }

    /// Resets AIMD state, history, cooldown, and counters for PIE isolation.
    pub fn reset(&mut self) {
        self.current_rate_bytes_per_sec = self.config.initial_rate_bytes_per_sec;
        self.level = CongestionLevel::Clear;
        self.smoothed_loss_ppm = 0;
        self.smoothed_jitter_us = 0;
        self.last_rtt_us = 0;
        self.jitter_history.clear();
        self.cooldown_until_tick = 0;
        self.last_sample_tick = None;
        self.sample_count = 0;
        self.backoff_count = 0;
        self.recovery_increase_count = 0;
    }

    /// Computes a deterministic BLAKE3 digest of the congestion controller's full state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound-net-congestion-aimd-v1");
        hasher.write_u64(self.config.min_rate_bytes_per_sec);
        hasher.write_u64(self.config.max_rate_bytes_per_sec);
        hasher.write_u64(self.config.initial_rate_bytes_per_sec);
        hasher.write_u64(self.config.additive_increase_bytes_per_sec);
        hasher.write_u32(self.config.congested_decrease_ppm);
        hasher.write_u32(self.config.severe_decrease_ppm);
        hasher.write_u32(self.config.elevated_loss_ppm);
        hasher.write_u32(self.config.congested_loss_ppm);
        hasher.write_u32(self.config.severe_loss_ppm);
        hasher.write_u64(self.config.elevated_jitter_us);
        hasher.write_u64(self.config.congested_jitter_us);
        hasher.write_u64(self.config.severe_jitter_us);
        hasher.write_u64(self.config.jitter_trend_window as u64);
        hasher.write_u64(self.config.jitter_rising_delta_us);
        hasher.write_u64(self.config.recovery_cooldown_ticks);
        hasher.write_u32(self.config.ewma_alpha_ppm);
        hasher.write_u64(self.current_rate_bytes_per_sec);
        hasher.write_bytes(&[self.level.tag()]);
        hasher.write_u32(self.smoothed_loss_ppm);
        hasher.write_u64(self.smoothed_jitter_us);
        hasher.write_u64(self.last_rtt_us);
        hasher.write_u64(self.cooldown_until_tick);
        match self.last_sample_tick {
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_u64(self.sample_count);
        hasher.write_u64(self.backoff_count);
        hasher.write_u64(self.recovery_increase_count);
        hasher.write_u64(self.jitter_history.len() as u64);
        for &j in &self.jitter_history {
            hasher.write_u64(j);
        }
        hasher.finalize()
    }
}

/// Combined configuration for [`NetworkBandwidthController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkBandwidthConfig {
    pub shaper: TokenBucketConfig,
    pub scheduler: PrioritySchedulerConfig,
    pub congestion: CongestionConfig,
}

impl NetworkBandwidthConfig {
    /// Validates all sub-configs and cross-component consistency.
    pub fn validate(&self) -> Result<(), BandwidthControlError> {
        self.shaper.validate()?;
        self.scheduler.validate()?;
        self.congestion.validate()?;
        let min_framing = self
            .scheduler
            .datagram_header_bytes
            .saturating_add(self.scheduler.packet_header_bytes);
        if min_framing >= self.shaper.max_mtu_bytes {
            return Err(BandwidthControlError::InvalidConfig {
                field: "datagram_header_bytes",
                reason: format!(
                    "combined framing overhead ({min_framing}) must be < max_mtu_bytes ({})",
                    self.shaper.max_mtu_bytes
                ),
            });
        }
        Ok(())
    }
}

/// Observable telemetry snapshot emitted by [`NetworkBandwidthController::metrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthMetricsSnapshot {
    pub current_rate_bytes_per_sec: u64,
    pub available_budget_bytes: u64,
    pub congestion_level: CongestionLevel,
    pub in_recovery_cooldown: bool,
    pub cooldown_remaining_ticks: u64,
    pub queued_packets: usize,
    pub queued_payload_bytes: usize,
    pub total_enqueued_packets: u64,
    pub total_sent_packets: u64,
    pub total_sent_datagrams: u64,
    pub total_sent_bytes: u64,
    pub total_budget_granted_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_queue_full: u64,
    pub dropped_expired: u64,
    pub dropped_oversized: u64,
    pub backoff_count: u64,
    pub recovery_increase_count: u64,
    pub effective_utilization_ppm: u32,
    pub state_hash: [u8; 32],
}

/// Unified deterministic bandwidth budgeting, priority packet scheduling, and AIMD congestion facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkBandwidthController {
    shaper: TokenBucketShaper,
    scheduler: PriorityPacketScheduler,
    congestion: CongestionController,
}

impl NetworkBandwidthController {
    /// Creates a new validated [`NetworkBandwidthController`], aligning shaper rate to congestion initial rate.
    pub fn new(mut config: NetworkBandwidthConfig) -> Result<Self, BandwidthControlError> {
        config.validate()?;
        config.shaper.rate_bytes_per_sec = config.congestion.initial_rate_bytes_per_sec;
        let shaper = TokenBucketShaper::new(config.shaper)?;
        let scheduler = PriorityPacketScheduler::new(config.scheduler)?;
        let congestion = CongestionController::new(config.congestion)?;
        Ok(Self {
            shaper,
            scheduler,
            congestion,
        })
    }

    /// Returns a shared reference to the underlying [`TokenBucketShaper`].
    #[must_use]
    pub const fn shaper(&self) -> &TokenBucketShaper {
        &self.shaper
    }

    /// Returns a shared reference to the underlying [`PriorityPacketScheduler`].
    #[must_use]
    pub const fn scheduler(&self) -> &PriorityPacketScheduler {
        &self.scheduler
    }

    /// Returns a shared reference to the underlying [`CongestionController`].
    #[must_use]
    pub const fn congestion(&self) -> &CongestionController {
        &self.congestion
    }

    /// Returns the currently available token budget in bytes.
    #[must_use]
    pub const fn available_budget_bytes(&self) -> u64 {
        self.shaper.available_bytes()
    }

    /// Enqueues an outgoing packet request for priority scheduling.
    pub fn enqueue(
        &mut self,
        current_tick: u64,
        request: PacketRequest,
    ) -> Result<u64, BandwidthControlError> {
        self.scheduler
            .enqueue(current_tick, request, self.shaper.max_mtu_bytes())
    }

    /// Feeds a link telemetry sample into the AIMD controller and synchronizes the token bucket rate.
    pub fn on_congestion_sample(
        &mut self,
        sample: CongestionSample,
    ) -> Result<CongestionDecision, BandwidthControlError> {
        let decision = self.congestion.observe(sample)?;
        self.shaper
            .set_rate_bytes_per_sec(decision.new_rate_bytes_per_sec)?;
        Ok(decision)
    }

    /// Advances one fixed tick: refills the token bucket and packs eligible packets into datagrams.
    pub fn tick(&mut self, current_tick: u64) -> ScheduledBatch {
        let _ = self.shaper.refill_tick();
        self.scheduler.schedule_tick(current_tick, &mut self.shaper)
    }

    /// Captures a point-in-time observability metrics snapshot at `current_tick`.
    #[must_use]
    pub fn metrics(&self, current_tick: u64) -> BandwidthMetricsSnapshot {
        let granted = self.shaper.total_granted_bytes();
        let sent = self.scheduler.total_sent_bytes();
        let utilization_ppm = compute_ratio_ppm(sent, granted);
        let cooldown_remaining = self.congestion.cooldown_remaining_ticks(current_tick);

        BandwidthMetricsSnapshot {
            current_rate_bytes_per_sec: self.congestion.current_rate_bytes_per_sec(),
            available_budget_bytes: self.shaper.available_bytes(),
            congestion_level: self.congestion.level(),
            in_recovery_cooldown: cooldown_remaining > 0,
            cooldown_remaining_ticks: cooldown_remaining,
            queued_packets: self.scheduler.queued_packets(),
            queued_payload_bytes: self.scheduler.queued_payload_bytes(),
            total_enqueued_packets: self.scheduler.total_enqueued_packets(),
            total_sent_packets: self.scheduler.total_sent_packets(),
            total_sent_datagrams: self.scheduler.total_sent_datagrams(),
            total_sent_bytes: sent,
            total_budget_granted_bytes: granted,
            dropped_packets: self.scheduler.total_dropped_packets(),
            dropped_queue_full: self.scheduler.dropped_queue_full(),
            dropped_expired: self.scheduler.dropped_expired(),
            dropped_oversized: self.scheduler.dropped_oversized(),
            backoff_count: self.congestion.backoff_count(),
            recovery_increase_count: self.congestion.recovery_increase_count(),
            effective_utilization_ppm: utilization_ppm,
            state_hash: self.state_hash(),
        }
    }

    /// Resets all sub-components cleanly for PIE session isolation.
    pub fn reset(&mut self) {
        self.shaper.reset();
        self.scheduler.reset();
        self.congestion.reset();
    }

    /// Computes a combined BLAKE3 digest across shaper, scheduler, and congestion controller.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound-net-bandwidth-controller-v1");
        hasher.write_bytes(&self.shaper.state_hash());
        hasher.write_bytes(&self.scheduler.state_hash());
        hasher.write_bytes(&self.congestion.state_hash());
        hasher.finalize()
    }
}

#[must_use]
fn scale_rate_ppm(rate: u64, factor_ppm: u32) -> u64 {
    ((u128::from(rate) * u128::from(factor_ppm)) / u128::from(PPM_SCALE)) as u64
}

#[must_use]
fn ewma_u64(prev: u64, sample: u64, alpha_ppm: u32) -> u64 {
    let alpha = u128::from(alpha_ppm);
    let inv = u128::from(PPM_SCALE.saturating_sub(alpha_ppm));
    let blended = u128::from(sample)
        .saturating_mul(alpha)
        .saturating_add(u128::from(prev).saturating_mul(inv));
    (blended / u128::from(PPM_SCALE)) as u64
}

#[must_use]
fn compute_ratio_ppm(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled =
        u128::from(numerator).saturating_mul(u128::from(PPM_SCALE)) / u128::from(denominator);
    scaled.min(u128::from(PPM_SCALE)) as u32
}

#[cfg(test)]
mod tests {
    use super::{
        BandwidthControlError, CongestionConfig, CongestionController, CongestionLevel,
        CongestionSample, NetworkBandwidthConfig, NetworkBandwidthController, PacketPriority,
        PacketRequest, PriorityPacketScheduler, PrioritySchedulerConfig, PriorityWeights,
        TokenBucketConfig, TokenBucketShaper,
    };
    use crate::types::PPM_SCALE;

    #[test]
    fn token_bucket_refill_is_exact_without_float_drift() {
        let cfg = TokenBucketConfig {
            rate_bytes_per_sec: 10_000,
            tick_rate_hz: 60,
            burst_cap_bytes: 20_000,
            max_mtu_bytes: 1200,
            initial_tokens_bytes: 0,
        };
        let mut shaper = TokenBucketShaper::new(cfg).unwrap();
        let mut total_added = 0_u64;
        for _ in 0..60 {
            total_added += shaper.refill_tick();
        }
        assert_eq!(total_added, 10_000);
        assert_eq!(shaper.available_bytes(), 10_000);
        assert_eq!(shaper.effective_mtu_budget(), 1200);
    }

    #[test]
    fn token_bucket_enforces_burst_cap_and_mtu_limit() {
        let cfg = TokenBucketConfig {
            rate_bytes_per_sec: 60_000,
            tick_rate_hz: 60,
            burst_cap_bytes: 1500,
            max_mtu_bytes: 1000,
            initial_tokens_bytes: 500,
        };
        let mut shaper = TokenBucketShaper::new(cfg).unwrap();
        assert_eq!(shaper.refill_tick(), 1000);
        assert_eq!(shaper.available_bytes(), 1500);
        assert_eq!(shaper.refill_tick(), 0);
        assert!(!shaper.can_send_datagram(1001));
        assert!(!shaper.try_consume_datagram(1001));
        assert!(shaper.try_consume_datagram(1000));
        assert_eq!(shaper.available_bytes(), 500);
    }

    #[test]
    fn invalid_configs_are_rejected_with_field_names() {
        let bad_bucket = TokenBucketConfig {
            burst_cap_bytes: 500,
            max_mtu_bytes: 1200,
            ..TokenBucketConfig::default()
        };
        assert!(matches!(
            TokenBucketShaper::new(bad_bucket),
            Err(BandwidthControlError::InvalidConfig {
                field: "burst_cap_bytes",
                ..
            })
        ));

        let bad_weights = PrioritySchedulerConfig {
            weights: PriorityWeights {
                critical: 200,
                reliable: 300,
                state_delta: 200,
                unreliable: 100,
            },
            ..PrioritySchedulerConfig::default()
        };
        assert!(matches!(
            PriorityPacketScheduler::new(bad_weights),
            Err(BandwidthControlError::InvalidConfig {
                field: "weights",
                ..
            })
        ));

        let bad_congestion = CongestionConfig {
            congested_decrease_ppm: PPM_SCALE,
            ..CongestionConfig::default()
        };
        assert!(matches!(
            CongestionController::new(bad_congestion),
            Err(BandwidthControlError::InvalidConfig {
                field: "congested_decrease_ppm",
                ..
            })
        ));
    }

    #[test]
    fn congestion_rejects_out_of_range_loss_and_backward_tick() {
        let mut cc = CongestionController::new(CongestionConfig::default()).unwrap();
        assert!(matches!(
            cc.observe(CongestionSample {
                tick: 1,
                loss_rate_ppm: PPM_SCALE + 1,
                rtt_us: 20_000,
                rtt_jitter_us: 1_000,
            }),
            Err(BandwidthControlError::InvalidSample {
                field: "loss_rate_ppm",
                ..
            })
        ));

        cc.observe(CongestionSample {
            tick: 10,
            loss_rate_ppm: 0,
            rtt_us: 20_000,
            rtt_jitter_us: 1_000,
        })
        .unwrap();

        assert!(matches!(
            cc.observe(CongestionSample {
                tick: 9,
                loss_rate_ppm: 0,
                rtt_us: 20_000,
                rtt_jitter_us: 1_000,
            }),
            Err(BandwidthControlError::InvalidSample { field: "tick", .. })
        ));
    }

    #[test]
    fn tie_break_uses_channel_id_then_sequence() {
        let mut shaper = TokenBucketShaper::new(TokenBucketConfig {
            rate_bytes_per_sec: 60_000,
            tick_rate_hz: 60,
            burst_cap_bytes: 2000,
            max_mtu_bytes: 1200,
            initial_tokens_bytes: 1200,
        })
        .unwrap();
        let mut sched = PriorityPacketScheduler::new(PrioritySchedulerConfig::default()).unwrap();

        let s0 = sched
            .enqueue(
                0,
                PacketRequest::new(5, PacketPriority::Reliable, vec![1; 100]),
                1200,
            )
            .unwrap();
        let s1 = sched
            .enqueue(
                0,
                PacketRequest::new(2, PacketPriority::Reliable, vec![2; 100]),
                1200,
            )
            .unwrap();
        let s2 = sched
            .enqueue(
                0,
                PacketRequest::new(2, PacketPriority::Reliable, vec![3; 100]),
                1200,
            )
            .unwrap();

        let batch = sched.schedule_tick(0, &mut shaper);
        assert_eq!(batch.datagrams.len(), 1);
        let seqs: Vec<(u16, u64)> = batch.datagrams[0]
            .packets
            .iter()
            .map(|p| (p.channel_id, p.sequence))
            .collect();
        assert_eq!(seqs, vec![(2, s1), (2, s2), (5, s0)]);
    }

    #[test]
    fn facade_reset_restores_initial_state_hash() {
        let mut ctrl = NetworkBandwidthController::new(NetworkBandwidthConfig::default()).unwrap();
        let initial_hash = ctrl.state_hash();

        ctrl.enqueue(
            0,
            PacketRequest::new(1, PacketPriority::Critical, vec![0xAA; 200]),
        )
        .unwrap();
        let _ = ctrl.tick(1);
        let decision = ctrl
            .on_congestion_sample(CongestionSample {
                tick: 1,
                loss_rate_ppm: 120_000,
                rtt_us: 50_000,
                rtt_jitter_us: 90_000,
            })
            .unwrap();
        assert_eq!(decision.level, CongestionLevel::Severe);
        assert_ne!(ctrl.state_hash(), initial_hash);

        ctrl.reset();
        assert_eq!(ctrl.state_hash(), initial_hash);
        let snap = ctrl.metrics(0);
        assert_eq!(snap.backoff_count, 0);
        assert_eq!(snap.total_sent_packets, 0);
        assert_eq!(snap.queued_packets, 0);
    }
}
