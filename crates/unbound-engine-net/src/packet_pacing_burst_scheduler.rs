use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for BLAKE3 state hashing of [`PacketPacingBurstScheduler`].
pub const PACKET_PACING_BURST_SCHEDULER_HASH_DOMAIN: &[u8] =
    b"unbound.net.packet_pacing_burst_scheduler.v1";

/// Number of microseconds in one second for integer token-bucket pacing.
pub const PACING_US_PER_SEC: u64 = 1_000_000;

/// Default per-peer pacing rate in bytes per second (`64 KB/s`).
pub const DEFAULT_PACING_RATE_BYTES_PER_SEC: u64 = 64_000;

/// Default maximum burst token capacity per peer in bytes (`4 * 1200` MTU).
pub const DEFAULT_PACING_MAX_BURST_BYTES: u64 = 4_800;

/// Default maximum number of peers tracked simultaneously.
pub const DEFAULT_PACING_MAX_PEERS: usize = 64;

/// Default maximum number of queued outbound packets per peer.
pub const DEFAULT_PACING_MAX_QUEUE_PER_PEER: usize = 128;

/// Deterministic identifier for a network peer managed by [`PacketPacingBurstScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PacingPeerId(pub u64);

impl PacingPeerId {
    /// Creates a new [`PacingPeerId`] from a raw `u64` value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for PacingPeerId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for PacingPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer#{}", self.0)
    }
}

/// Deterministic identifier for an outbound packet queued in [`PacketPacingBurstScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PacedPacketId(pub u64);

impl PacedPacketId {
    /// Creates a new [`PacedPacketId`] from a raw `u64` value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for PacedPacketId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for PacedPacketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pkt#{}", self.0)
    }
}

/// Pure-integer configuration for [`PacketPacingBurstScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacingConfig {
    /// Default per-peer egress pacing rate in bytes per second (must be `> 0`).
    pub default_rate_bytes_per_sec: u64,
    /// Maximum burst capacity of each peer's token bucket in bytes (must be `> 0`).
    pub max_burst_bytes: u64,
    /// Maximum number of concurrent peers tracked by the scheduler (must be `> 0`).
    pub max_peers: usize,
    /// Maximum number of pending packets queued per peer (must be `> 0`).
    pub max_queue_per_peer: usize,
}

impl Default for PacingConfig {
    fn default() -> Self {
        Self {
            default_rate_bytes_per_sec: DEFAULT_PACING_RATE_BYTES_PER_SEC,
            max_burst_bytes: DEFAULT_PACING_MAX_BURST_BYTES,
            max_peers: DEFAULT_PACING_MAX_PEERS,
            max_queue_per_peer: DEFAULT_PACING_MAX_QUEUE_PER_PEER,
        }
    }
}

impl PacingConfig {
    /// Validates that all configuration bounds are strictly positive.
    pub fn validate(&self) -> Result<(), PacingError> {
        if self.default_rate_bytes_per_sec == 0 {
            return Err(PacingError::InvalidConfig(
                "default_rate_bytes_per_sec must be greater than zero",
            ));
        }
        if self.max_burst_bytes == 0 {
            return Err(PacingError::InvalidConfig(
                "max_burst_bytes must be greater than zero",
            ));
        }
        if self.max_peers == 0 {
            return Err(PacingError::InvalidConfig(
                "max_peers must be greater than zero",
            ));
        }
        if self.max_queue_per_peer == 0 {
            return Err(PacingError::InvalidConfig(
                "max_queue_per_peer must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// Outbound packet submission request for [`PacketPacingBurstScheduler::enqueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacedPacketRequest {
    /// Caller-assigned packet identifier echoed back in [`DispatchedPacket`].
    pub packet_id: PacedPacketId,
    /// Packet wire size in bytes (must be `> 0`).
    pub size_bytes: u32,
    /// Scheduling priority where larger numerical values are dispatched first.
    pub priority: u8,
}

/// Packet released for immediate transmission by [`PacketPacingBurstScheduler::poll_ready`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchedPacket {
    /// Destination peer identifier.
    pub peer_id: PacingPeerId,
    /// Released packet identifier.
    pub packet_id: PacedPacketId,
    /// Released packet size in bytes.
    pub size_bytes: u32,
    /// Poll timestamp in microseconds when the packet was dispatched.
    pub dispatch_time_us: u64,
}

/// Errors returned by [`PacketPacingBurstScheduler`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacingError {
    /// One or more [`PacingConfig`] parameters violate required bounds.
    InvalidConfig(&'static str),
    /// Peer pacing rate was set to zero bytes per second.
    InvalidRate,
    /// Attempted to enqueue a zero-byte packet.
    EmptyPacketNotAllowed,
    /// Adding a new peer would exceed [`PacingConfig::max_peers`].
    CapacityExceeded,
    /// Peer's pending queue has reached [`PacingConfig::max_queue_per_peer`].
    PeerQueueFull(PacingPeerId),
}

impl fmt::Display for PacingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid pacing configuration: {reason}"),
            Self::InvalidRate => write!(f, "peer pacing rate must be greater than zero"),
            Self::EmptyPacketNotAllowed => write!(f, "empty zero-byte packet is not allowed"),
            Self::CapacityExceeded => write!(f, "maximum tracked peer capacity exceeded"),
            Self::PeerQueueFull(peer) => write!(f, "outbound pacing queue is full for {peer}"),
        }
    }
}

impl Error for PacingError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedPacket {
    packet_id: PacedPacketId,
    size_bytes: u32,
    priority: u8,
    enqueue_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerPacingState {
    rate_bytes_per_sec: u64,
    /// Signed token balance in bytes; negative values represent oversize-packet deficit credit.
    tokens_bytes: i128,
    /// Fractional microsecond-byte remainder strictly in `0..PACING_US_PER_SEC`.
    byte_us_remainder: u64,
    /// Pending packets deterministically ordered by `(priority_desc, enqueue_seq_asc)`.
    queue: BTreeMap<(Reverse<u8>, u64), QueuedPacket>,
}

impl PeerPacingState {
    fn new(rate_bytes_per_sec: u64, max_burst_bytes: u64) -> Self {
        Self {
            rate_bytes_per_sec,
            tokens_bytes: i128::from(max_burst_bytes),
            byte_us_remainder: 0,
            queue: BTreeMap::new(),
        }
    }

    fn refill(&mut self, dt_us: u64, max_burst_bytes: u64) {
        if dt_us == 0 {
            return;
        }
        let max_burst = i128::from(max_burst_bytes);
        if self.tokens_bytes >= max_burst {
            self.tokens_bytes = max_burst;
            self.byte_us_remainder = 0;
            return;
        }

        let us_per_sec = u128::from(PACING_US_PER_SEC);
        let total_byte_us = u128::from(self.rate_bytes_per_sec)
            .saturating_mul(u128::from(dt_us))
            .saturating_add(u128::from(self.byte_us_remainder));
        let added_bytes_u128 = total_byte_us / us_per_sec;
        let remainder_u64 = (total_byte_us % us_per_sec) as u64;

        let added_bytes_i128 = i128::try_from(added_bytes_u128).unwrap_or(i128::MAX);
        let updated = self.tokens_bytes.saturating_add(added_bytes_i128);
        if updated >= max_burst {
            self.tokens_bytes = max_burst;
            self.byte_us_remainder = 0;
        } else {
            self.tokens_bytes = updated;
            self.byte_us_remainder = remainder_u64;
        }
    }

    #[must_use]
    fn required_tokens_for_head(&self, max_burst_bytes: u64) -> Option<i128> {
        let (_, head) = self.queue.first_key_value()?;
        let pkt_size = i128::from(head.size_bytes);
        let max_burst = i128::from(max_burst_bytes);
        // Oversize single packets (`size_bytes > max_burst_bytes`) are allowed once the
        // bucket is full (`tokens == max_burst_bytes`), recording a negative deficit.
        Some(pkt_size.min(max_burst))
    }

    #[must_use]
    fn can_dispatch_head(&self, max_burst_bytes: u64) -> bool {
        self.required_tokens_for_head(max_burst_bytes)
            .is_some_and(|required| self.tokens_bytes >= required)
    }

    fn pop_ready_head(
        &mut self,
        peer_id: PacingPeerId,
        now_us: u64,
        max_burst_bytes: u64,
    ) -> Option<DispatchedPacket> {
        if !self.can_dispatch_head(max_burst_bytes) {
            return None;
        }
        let (_, head) = self.queue.pop_first()?;
        self.tokens_bytes = self
            .tokens_bytes
            .saturating_sub(i128::from(head.size_bytes));
        Some(DispatchedPacket {
            peer_id,
            packet_id: head.packet_id,
            size_bytes: head.size_bytes,
            dispatch_time_us: now_us,
        })
    }

    #[must_use]
    fn next_release_delay_us(&self, max_burst_bytes: u64) -> Option<u64> {
        let required = self.required_tokens_for_head(max_burst_bytes)?;
        if self.tokens_bytes >= required {
            return Some(0);
        }
        let deficit_bytes =
            u128::try_from(required.saturating_sub(self.tokens_bytes)).unwrap_or(u128::MAX);
        let us_per_sec = u128::from(PACING_US_PER_SEC);
        let needed_byte_us = deficit_bytes
            .saturating_mul(us_per_sec)
            .saturating_sub(u128::from(self.byte_us_remainder));
        let rate = u128::from(self.rate_bytes_per_sec.max(1));
        let delay_u128 = needed_byte_us.div_ceil(rate);
        Some(u64::try_from(delay_u128).unwrap_or(u64::MAX))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PacketPacingPieSnapshot {
    config: PacingConfig,
    peers: BTreeMap<PacingPeerId, PeerPacingState>,
    next_enqueue_seq: u64,
    last_poll_us: Option<u64>,
}

/// Deterministic multi-peer packet pacing and burst token-bucket scheduler.
///
/// Sits between congestion control and the network transport layer to smooth out
/// single-frame micro-bursts using pure-integer microsecond (`us`) token buckets,
/// deterministic `(priority_desc, enqueue_seq_asc)` queueing, and oversize-packet
/// deficit credit to prevent head-of-line starvation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketPacingBurstScheduler {
    config: PacingConfig,
    peers: BTreeMap<PacingPeerId, PeerPacingState>,
    next_enqueue_seq: u64,
    last_poll_us: Option<u64>,
    pie_snapshot: Option<Box<PacketPacingPieSnapshot>>,
}

impl PacketPacingBurstScheduler {
    /// Creates a new [`PacketPacingBurstScheduler`] after validating `config`.
    pub fn new(config: PacingConfig) -> Result<Self, PacingError> {
        config.validate()?;
        Ok(Self {
            config,
            peers: BTreeMap::new(),
            next_enqueue_seq: 0,
            last_poll_us: None,
            pie_snapshot: None,
        })
    }

    /// Returns the immutable configuration used by this scheduler.
    #[must_use]
    pub const fn config(&self) -> PacingConfig {
        self.config
    }

    /// Returns the number of peers currently tracked by the scheduler.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Returns the number of queued packets waiting for `peer_id`.
    #[must_use]
    pub fn queued_packets_for_peer(&self, peer_id: PacingPeerId) -> usize {
        self.peers
            .get(&peer_id)
            .map_or(0, |state| state.queue.len())
    }

    /// Returns the total number of queued packets across all peers.
    #[must_use]
    pub fn total_queued_packets(&self) -> usize {
        self.peers.values().map(|state| state.queue.len()).sum()
    }

    /// Returns the configured pacing rate in bytes per second for `peer_id`, if tracked.
    #[must_use]
    pub fn peer_rate_bytes_per_sec(&self, peer_id: PacingPeerId) -> Option<u64> {
        self.peers
            .get(&peer_id)
            .map(|state| state.rate_bytes_per_sec)
    }

    /// Returns the current signed token balance in bytes for `peer_id`, if tracked.
    #[must_use]
    pub fn peer_tokens_bytes(&self, peer_id: PacingPeerId) -> Option<i128> {
        self.peers.get(&peer_id).map(|state| state.tokens_bytes)
    }

    /// Removes `peer_id` and its pending queue from the scheduler, returning `true` if present.
    pub fn remove_peer(&mut self, peer_id: PacingPeerId) -> bool {
        self.peers.remove(&peer_id).is_some()
    }

    /// Sets or updates the egress pacing rate in bytes per second for `peer_id`.
    ///
    /// If `peer_id` is not yet tracked, it is registered with a full initial burst bucket
    /// subject to [`PacingConfig::max_peers`].
    pub fn set_peer_rate(
        &mut self,
        peer_id: PacingPeerId,
        rate_bytes_per_sec: u64,
    ) -> Result<(), PacingError> {
        if rate_bytes_per_sec == 0 {
            return Err(PacingError::InvalidRate);
        }
        if let Some(state) = self.peers.get_mut(&peer_id) {
            state.rate_bytes_per_sec = rate_bytes_per_sec;
            return Ok(());
        }
        if self.peers.len() >= self.config.max_peers {
            return Err(PacingError::CapacityExceeded);
        }
        self.peers.insert(
            peer_id,
            PeerPacingState::new(rate_bytes_per_sec, self.config.max_burst_bytes),
        );
        Ok(())
    }

    /// Enqueues an outbound packet for `peer_id`.
    ///
    /// If `peer_id` is not yet tracked, it is initialized with
    /// [`PacingConfig::default_rate_bytes_per_sec`] and a full burst bucket, subject to
    /// [`PacingConfig::max_peers`].
    pub fn enqueue(
        &mut self,
        peer_id: PacingPeerId,
        req: PacedPacketRequest,
    ) -> Result<(), PacingError> {
        if req.size_bytes == 0 {
            return Err(PacingError::EmptyPacketNotAllowed);
        }

        if let Some(state) = self.peers.get(&peer_id) {
            if state.queue.len() >= self.config.max_queue_per_peer {
                return Err(PacingError::PeerQueueFull(peer_id));
            }
        } else if self.peers.len() >= self.config.max_peers {
            return Err(PacingError::CapacityExceeded);
        }

        let enqueue_seq = self.next_enqueue_seq;
        self.next_enqueue_seq = self.next_enqueue_seq.saturating_add(1);

        let default_rate = self.config.default_rate_bytes_per_sec;
        let max_burst = self.config.max_burst_bytes;
        let state = self
            .peers
            .entry(peer_id)
            .or_insert_with(|| PeerPacingState::new(default_rate, max_burst));
        state.queue.insert(
            (Reverse(req.priority), enqueue_seq),
            QueuedPacket {
                packet_id: req.packet_id,
                size_bytes: req.size_bytes,
                priority: req.priority,
                enqueue_seq,
            },
        );
        Ok(())
    }

    /// Advances all peer token buckets to `now_us` and releases up to `max_packets` ready packets.
    ///
    /// Peers are polled deterministically in ascending [`PacingPeerId`] order (round-robin passes
    /// so no single peer starves higher-ID peers under a bounded `max_packets` budget). Within
    /// each peer, packets strictly dequeue by `(priority_desc, enqueue_seq_asc)`. If `now_us`
    /// moves backward relative to the previous poll timestamp, `dt_us = 0` is applied safely.
    pub fn poll_ready(&mut self, now_us: u64, max_packets: usize) -> Vec<DispatchedPacket> {
        let dt_us = match self.last_poll_us {
            None => {
                self.last_poll_us = Some(now_us);
                0
            }
            Some(prev_us) => {
                if now_us >= prev_us {
                    self.last_poll_us = Some(now_us);
                    now_us - prev_us
                } else {
                    0
                }
            }
        };

        let max_burst = self.config.max_burst_bytes;
        if dt_us > 0 {
            for state in self.peers.values_mut() {
                state.refill(dt_us, max_burst);
            }
        }

        if max_packets == 0 || self.peers.is_empty() {
            return Vec::new();
        }

        let mut dispatched = Vec::with_capacity(max_packets.min(self.total_queued_packets()));
        while dispatched.len() < max_packets {
            let mut progressed = false;
            for (&peer_id, state) in &mut self.peers {
                if dispatched.len() >= max_packets {
                    break;
                }
                if let Some(pkt) = state.pop_ready_head(peer_id, now_us, max_burst) {
                    dispatched.push(pkt);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }

        dispatched
    }

    /// Returns the exact minimum delay in microseconds until `peer_id`'s head-of-line packet
    /// becomes eligible for dispatch, or `None` if `peer_id` has no queued packets.
    #[must_use]
    pub fn next_release_delay_us(&self, peer_id: PacingPeerId) -> Option<u64> {
        self.peers
            .get(&peer_id)
            .and_then(|state| state.next_release_delay_us(self.config.max_burst_bytes))
    }

    /// Computes a domain-separated BLAKE3 digest of the scheduler configuration, clock/sequence
    /// state, and all per-peer buckets and queues in deterministic [`PacingPeerId`] order.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(PACKET_PACING_BURST_SCHEDULER_HASH_DOMAIN);
        hasher.write_u64(self.config.default_rate_bytes_per_sec);
        hasher.write_u64(self.config.max_burst_bytes);
        hasher.write_u64(self.config.max_peers as u64);
        hasher.write_u64(self.config.max_queue_per_peer as u64);
        hasher.write_u64(self.next_enqueue_seq);
        write_opt_u64(&mut hasher, self.last_poll_us);
        hasher.write_u64(self.peers.len() as u64);

        for (peer_id, state) in &self.peers {
            hasher.write_u64(peer_id.0);
            hasher.write_u64(state.rate_bytes_per_sec);
            hasher.write_bytes(&state.tokens_bytes.to_le_bytes());
            hasher.write_u64(state.byte_us_remainder);
            hasher.write_u64(state.queue.len() as u64);
            for pkt in state.queue.values() {
                hasher.write_u64(pkt.packet_id.0);
                hasher.write_u32(pkt.size_bytes);
                hasher.write_bytes(&[pkt.priority]);
                hasher.write_u64(pkt.enqueue_seq);
            }
        }

        hasher.finalize()
    }

    /// Clears all peer states, pending queues, clock timestamp, and sequence counter for
    /// Play-In-Editor (PIE) reset while preserving [`PacingConfig`].
    pub fn reset_for_pie(&mut self) {
        self.peers.clear();
        self.next_enqueue_seq = 0;
        self.last_poll_us = None;
    }
}

impl PieParticipant for PacketPacingBurstScheduler {
    fn participant_name(&self) -> &'static str {
        "net_packet_pacing_burst_scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(PacketPacingPieSnapshot {
            config: self.config,
            peers: self.peers.clone(),
            next_enqueue_seq: self.next_enqueue_seq,
            last_poll_us: self.last_poll_us,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.peers = snapshot.peers;
            self.next_enqueue_seq = snapshot.next_enqueue_seq;
            self.last_poll_us = snapshot.last_poll_us;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    hasher.write_bool(value.is_some());
    hasher.write_u64(value.unwrap_or(0));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_zero_bounds() {
        let base = PacingConfig::default();
        assert_eq!(base.validate(), Ok(()));

        assert!(matches!(
            PacketPacingBurstScheduler::new(PacingConfig {
                default_rate_bytes_per_sec: 0,
                ..base
            }),
            Err(PacingError::InvalidConfig(_))
        ));
        assert!(matches!(
            PacketPacingBurstScheduler::new(PacingConfig {
                max_burst_bytes: 0,
                ..base
            }),
            Err(PacingError::InvalidConfig(_))
        ));
        assert!(matches!(
            PacketPacingBurstScheduler::new(PacingConfig {
                max_peers: 0,
                ..base
            }),
            Err(PacingError::InvalidConfig(_))
        ));
        assert!(matches!(
            PacketPacingBurstScheduler::new(PacingConfig {
                max_queue_per_peer: 0,
                ..base
            }),
            Err(PacingError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_empty_packet_zero_rate_and_capacity_limits() {
        let config = PacingConfig {
            default_rate_bytes_per_sec: 10_000,
            max_burst_bytes: 2_000,
            max_peers: 1,
            max_queue_per_peer: 2,
        };
        let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
        let p1 = PacingPeerId::new(1);
        let p2 = PacingPeerId::new(2);

        assert_eq!(sched.set_peer_rate(p1, 0), Err(PacingError::InvalidRate));
        assert_eq!(
            sched.enqueue(
                p1,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(1),
                    size_bytes: 0,
                    priority: 1,
                }
            ),
            Err(PacingError::EmptyPacketNotAllowed)
        );

        sched
            .enqueue(
                p1,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(10),
                    size_bytes: 500,
                    priority: 1,
                },
            )
            .expect("slot 1");
        sched
            .enqueue(
                p1,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(11),
                    size_bytes: 500,
                    priority: 1,
                },
            )
            .expect("slot 2");
        assert_eq!(
            sched.enqueue(
                p1,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(12),
                    size_bytes: 500,
                    priority: 1,
                },
            ),
            Err(PacingError::PeerQueueFull(p1))
        );
        assert_eq!(
            sched.enqueue(
                p2,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(20),
                    size_bytes: 500,
                    priority: 1,
                },
            ),
            Err(PacingError::CapacityExceeded)
        );
        assert_eq!(
            sched.set_peer_rate(p2, 20_000),
            Err(PacingError::CapacityExceeded)
        );
    }

    #[test]
    fn priority_desc_and_enqueue_seq_asc_ordering() {
        let config = PacingConfig {
            default_rate_bytes_per_sec: 100_000,
            max_burst_bytes: 10_000,
            max_peers: 4,
            max_queue_per_peer: 8,
        };
        let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
        let peer = PacingPeerId::new(5);

        for (id, prio) in [(1, 10), (2, 200), (3, 50), (4, 200), (5, 10)] {
            sched
                .enqueue(
                    peer,
                    PacedPacketRequest {
                        packet_id: PacedPacketId::new(id),
                        size_bytes: 100,
                        priority: prio,
                    },
                )
                .expect("enqueue");
        }

        let out = sched.poll_ready(1_000, 10);
        let ids: Vec<u64> = out.iter().map(|p| p.packet_id.raw()).collect();
        assert_eq!(ids, vec![2, 4, 3, 1, 5]);
    }

    #[test]
    fn microsecond_remainder_prevents_low_rate_truncation_starvation() {
        // 100 bytes/sec polled every 1_000 us (1 ms) => 0.1 bytes per tick.
        // Without remainder accumulation, integer division would yield 0 forever.
        let config = PacingConfig {
            default_rate_bytes_per_sec: 100,
            max_burst_bytes: 10,
            max_peers: 2,
            max_queue_per_peer: 4,
        };
        let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
        let peer = PacingPeerId::new(1);

        // Drain initial 10-byte burst at t = 0.
        sched
            .enqueue(
                peer,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(1),
                    size_bytes: 10,
                    priority: 1,
                },
            )
            .expect("enqueue burst");
        assert_eq!(sched.poll_ready(0, 4).len(), 1);
        assert_eq!(sched.peer_tokens_bytes(peer), Some(0));

        // Enqueue a 2-byte packet: needs 20_000 us = 20 ticks of 1_000 us each.
        sched
            .enqueue(
                peer,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(2),
                    size_bytes: 2,
                    priority: 1,
                },
            )
            .expect("enqueue paced");
        assert_eq!(sched.next_release_delay_us(peer), Some(20_000));

        for step in 1..20_u64 {
            let released = sched.poll_ready(step * 1_000, 4);
            assert!(released.is_empty(), "should not release at step {step}");
        }
        let released = sched.poll_ready(20_000, 4);
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].packet_id, PacedPacketId::new(2));
        assert_eq!(released[0].dispatch_time_us, 20_000);
    }

    #[test]
    fn oversize_packet_uses_deficit_credit_and_recovers_without_starvation() {
        let config = PacingConfig {
            default_rate_bytes_per_sec: 1_000,
            max_burst_bytes: 1_000,
            max_peers: 2,
            max_queue_per_peer: 4,
        };
        let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
        let peer = PacingPeerId::new(7);

        // Oversize 2_500-byte packet (> max_burst_bytes = 1_000) + normal 500-byte packet.
        sched
            .enqueue(
                peer,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(100),
                    size_bytes: 2_500,
                    priority: 10,
                },
            )
            .expect("enqueue oversize");
        sched
            .enqueue(
                peer,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(101),
                    size_bytes: 500,
                    priority: 5,
                },
            )
            .expect("enqueue follow-up");

        // Bucket starts full (1_000), so oversize packet dispatches immediately with -1_500 deficit.
        let batch1 = sched.poll_ready(0, 4);
        assert_eq!(batch1.len(), 1);
        assert_eq!(batch1[0].packet_id, PacedPacketId::new(100));
        assert_eq!(sched.peer_tokens_bytes(peer), Some(-1_500));

        // Next 500-byte packet requires recovering 1_500 deficit + 500 = 2_000 bytes => 2_000_000 us.
        assert_eq!(sched.next_release_delay_us(peer), Some(2_000_000));
        assert!(sched.poll_ready(1_999_999, 4).is_empty());

        let batch2 = sched.poll_ready(2_000_000, 4);
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].packet_id, PacedPacketId::new(101));
        assert_eq!(sched.peer_tokens_bytes(peer), Some(0));
    }

    #[test]
    fn clock_regression_and_extreme_u64_timestamps_never_underflow_or_overflow() {
        let config = PacingConfig {
            default_rate_bytes_per_sec: u64::MAX / 2,
            max_burst_bytes: 4_000,
            max_peers: 2,
            max_queue_per_peer: 4,
        };
        let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
        let peer = PacingPeerId::new(3);

        sched
            .enqueue(
                peer,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(1),
                    size_bytes: 4_000,
                    priority: 1,
                },
            )
            .expect("enqueue 1");
        assert_eq!(sched.poll_ready(5_000, 1).len(), 1);

        sched
            .enqueue(
                peer,
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(2),
                    size_bytes: 1_000,
                    priority: 1,
                },
            )
            .expect("enqueue 2");

        // Regressed timestamp (< 5_000) must apply dt_us = 0 and never panic or refill.
        assert!(sched.poll_ready(1_000, 4).is_empty());
        assert_eq!(sched.peer_tokens_bytes(peer), Some(0));

        // Huge jump to u64::MAX must clamp cleanly to max_burst_bytes without u128 overflow.
        let released = sched.poll_ready(u64::MAX, 4);
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].packet_id, PacedPacketId::new(2));
        assert_eq!(sched.peer_tokens_bytes(peer), Some(3_000));
    }

    #[test]
    fn reset_for_pie_restores_initial_state_hash() {
        let mut sched = PacketPacingBurstScheduler::new(PacingConfig::default()).expect("default");
        let initial_hash = sched.state_hash();

        sched
            .enqueue(
                PacingPeerId::new(9),
                PacedPacketRequest {
                    packet_id: PacedPacketId::new(42),
                    size_bytes: 1_200,
                    priority: 3,
                },
            )
            .expect("enqueue");
        let _ = sched.poll_ready(10_000, 1);
        assert_ne!(sched.state_hash(), initial_hash);

        sched.reset_for_pie();
        assert_eq!(sched.peer_count(), 0);
        assert_eq!(sched.total_queued_packets(), 0);
        assert_eq!(sched.state_hash(), initial_hash);
    }
}
