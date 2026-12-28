use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// Domain separator for deterministic `blake3` state digests of
/// [`NetSnapshotDeltaAckWindowTracker`].
pub const NET_SNAPSHOT_DELTA_ACK_WINDOW_TRACKER_HASH_DOMAIN: &[u8] =
    b"unbound-engine-net::net_snapshot_delta_ack_window_tracker::v1";

/// Basis-point scale (10_000 = 100.00%) for pure-integer ACK / loss rates.
pub const ACK_RATE_BPS_SCALE: u32 = 10_000;

/// Permille scale (1_000 = 100.0%) for pure-integer ACK / loss rates.
pub const ACK_RATE_PERMILLE_SCALE: u32 = 1_000;

/// Width in bits of the per-peer sliding ACK bitmap window.
pub const ACK_WINDOW_BITS: u32 = 64;

/// Default maximum number of remote peers tracked concurrently.
pub const DEFAULT_ACK_WINDOW_MAX_PEERS: usize = 256;

/// Hard upper bound for configured peer capacity.
pub const MAX_ALLOWED_ACK_WINDOW_PEERS: usize = 4_096;

/// Default timeout threshold (in ticks) before an in-flight snapshot is marked lost.
pub const DEFAULT_ACK_TIMEOUT_TICKS: u64 = 60;

/// Hard upper bound for configured timeout threshold (in ticks).
pub const MAX_ALLOWED_ACK_TIMEOUT_TICKS: u64 = 60_000;

/// Default sliding history size (in resolved frames) for windowed ACK rate metrics.
pub const DEFAULT_ACK_HISTORY_WINDOW_SIZE: usize = 64;

/// Hard upper bound for configured sliding history size.
pub const MAX_ALLOWED_ACK_HISTORY_WINDOW_SIZE: usize = 256;

/// Strongly typed peer identifier for [`NetSnapshotDeltaAckWindowTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SnapshotAckPeerId(pub u64);

impl SnapshotAckPeerId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for SnapshotAckPeerId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for SnapshotAckPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer#{}", self.0)
    }
}

/// Errors produced by [`NetSnapshotDeltaAckWindowTracker`] configuration and operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AckWindowError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    PeerCapacityExceeded {
        peer_id: SnapshotAckPeerId,
        max_peers: usize,
    },
    PeerAlreadyRegistered {
        peer_id: SnapshotAckPeerId,
    },
    PeerNotFound {
        peer_id: SnapshotAckPeerId,
    },
    NonMonotonicSnapshotTick {
        peer_id: SnapshotAckPeerId,
        snapshot_tick: u64,
        last_sent_snapshot_tick: u64,
    },
    NonMonotonicSendTick {
        peer_id: SnapshotAckPeerId,
        sent_at_tick: u64,
        last_sent_at_tick: u64,
    },
    SequenceExhausted {
        peer_id: SnapshotAckPeerId,
    },
    InvalidAckPacket {
        peer_id: SnapshotAckPeerId,
        ack_seq: u32,
        reason: &'static str,
    },
}

impl fmt::Display for AckWindowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid ack window config field `{field}`: {reason}")
            }
            Self::PeerCapacityExceeded { peer_id, max_peers } => write!(
                f,
                "cannot register {peer_id}: max_peers={max_peers} reached"
            ),
            Self::PeerAlreadyRegistered { peer_id } => {
                write!(f, "{peer_id} is already registered")
            }
            Self::PeerNotFound { peer_id } => write!(f, "{peer_id} is not registered"),
            Self::NonMonotonicSnapshotTick {
                peer_id,
                snapshot_tick,
                last_sent_snapshot_tick,
            } => write!(
                f,
                "non-monotonic snapshot tick {snapshot_tick} for {peer_id} (last_sent_snapshot_tick={last_sent_snapshot_tick})"
            ),
            Self::NonMonotonicSendTick {
                peer_id,
                sent_at_tick,
                last_sent_at_tick,
            } => write!(
                f,
                "non-monotonic send tick {sent_at_tick} for {peer_id} (last_sent_at_tick={last_sent_at_tick})"
            ),
            Self::SequenceExhausted { peer_id } => {
                write!(f, "snapshot sequence space exhausted for {peer_id}")
            }
            Self::InvalidAckPacket {
                peer_id,
                ack_seq,
                reason,
            } => write!(
                f,
                "invalid ack packet (ack_seq={ack_seq}) for {peer_id}: {reason}"
            ),
        }
    }
}

impl Error for AckWindowError {}

/// Configuration for [`NetSnapshotDeltaAckWindowTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckWindowConfig {
    /// Maximum number of peers tracked simultaneously.
    pub max_peers: usize,
    /// Number of ticks after `sent_at_tick` before an unacknowledged snapshot is marked lost.
    pub ack_timeout_ticks: u64,
    /// Sliding window capacity (in resolved packets) for recent ACK/loss rate metrics.
    pub stats_window_size: usize,
    /// When `true`, a late ACK for a snapshot previously marked [`SentSnapshotStatus::TimedOutLost`]
    /// is still accepted to advance `latest_acked_baseline_tick`.
    pub allow_late_ack_baseline_advance: bool,
}

impl Default for AckWindowConfig {
    fn default() -> Self {
        Self {
            max_peers: DEFAULT_ACK_WINDOW_MAX_PEERS,
            ack_timeout_ticks: DEFAULT_ACK_TIMEOUT_TICKS,
            stats_window_size: DEFAULT_ACK_HISTORY_WINDOW_SIZE,
            allow_late_ack_baseline_advance: true,
        }
    }
}

impl AckWindowConfig {
    /// Validates all configuration bounds.
    pub fn validate(&self) -> Result<(), AckWindowError> {
        if self.max_peers == 0 || self.max_peers > MAX_ALLOWED_ACK_WINDOW_PEERS {
            return Err(AckWindowError::InvalidConfig {
                field: "max_peers",
                reason: "must be in 1..=MAX_ALLOWED_ACK_WINDOW_PEERS",
            });
        }
        if self.ack_timeout_ticks == 0 || self.ack_timeout_ticks > MAX_ALLOWED_ACK_TIMEOUT_TICKS {
            return Err(AckWindowError::InvalidConfig {
                field: "ack_timeout_ticks",
                reason: "must be in 1..=MAX_ALLOWED_ACK_TIMEOUT_TICKS",
            });
        }
        if self.stats_window_size == 0
            || self.stats_window_size > MAX_ALLOWED_ACK_HISTORY_WINDOW_SIZE
        {
            return Err(AckWindowError::InvalidConfig {
                field: "stats_window_size",
                reason: "must be in 1..=MAX_ALLOWED_ACK_HISTORY_WINDOW_SIZE",
            });
        }
        Ok(())
    }
}

/// Delivery lifecycle state of a transmitted delta snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SentSnapshotStatus {
    /// Sent and awaiting confirmation or timeout.
    InFlight,
    /// Confirmed received by the remote peer.
    Acknowledged,
    /// Exceeded `ack_timeout_ticks` without confirmation.
    TimedOutLost,
    /// Evicted from the 64-entry active window while still unacknowledged.
    EvictedLost,
}

impl SentSnapshotStatus {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::InFlight => 0,
            Self::Acknowledged => 1,
            Self::TimedOutLost => 2,
            Self::EvictedLost => 3,
        }
    }
}

/// Metadata tracked for a single transmitted snapshot packet inside a peer's sliding window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentSnapshotRecord {
    /// Monotonically increasing packet sequence number (1-based).
    pub seq: u32,
    /// Authoritative simulation tick encoded in this snapshot.
    pub snapshot_tick: u64,
    /// Optional baseline tick used for delta encoding (`None` for keyframe/full snapshot).
    pub base_tick: Option<u64>,
    /// Local tick at which the snapshot packet was transmitted.
    pub sent_at_tick: u64,
    /// Encoded payload size in bytes.
    pub payload_bytes: u32,
    /// Current delivery status.
    pub status: SentSnapshotStatus,
    /// Local tick at which confirmation was observed, if acknowledged.
    pub acked_at_tick: Option<u64>,
}

/// Remote ACK payload carrying the newest received sequence and a 64-bit prior-sequence bitmap.
///
/// Bit `i` (`0 <= i < 64`) of `ack_bitfield` corresponds to sequence `ack_seq - 1 - i`
/// (when `ack_seq > 1 + i`). A set bit (`1`) indicates that the remote peer received that sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteAckPacket {
    /// Highest snapshot sequence number reported by this ACK packet (1-based).
    pub ack_seq: u32,
    /// 64-bit bitfield covering the 64 sequences immediately preceding `ack_seq`.
    pub ack_bitfield: u64,
}

impl RemoteAckPacket {
    #[must_use]
    pub const fn new(ack_seq: u32, ack_bitfield: u64) -> Self {
        Self {
            ack_seq,
            ack_bitfield,
        }
    }

    /// Returns `true` if `seq` is confirmed by this packet's `ack_seq` or `ack_bitfield`.
    #[must_use]
    pub const fn acknowledges(&self, seq: u32) -> bool {
        if seq == 0 || self.ack_seq == 0 {
            return false;
        }
        if seq == self.ack_seq {
            return true;
        }
        if seq > self.ack_seq {
            return false;
        }
        let delta = self.ack_seq - seq;
        if delta > ACK_WINDOW_BITS {
            return false;
        }
        let bit_index = delta - 1;
        (self.ack_bitfield & (1_u64 << bit_index)) != 0
    }
}

/// Deterministic summary returned when processing a [`RemoteAckPacket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckProcessOutcome {
    pub peer_id: SnapshotAckPeerId,
    /// Sequence numbers transitioned from [`SentSnapshotStatus::InFlight`] to [`SentSnapshotStatus::Acknowledged`].
    pub newly_acked_seqs: Vec<u32>,
    /// Sequence numbers transitioned from [`SentSnapshotStatus::TimedOutLost`] to [`SentSnapshotStatus::Acknowledged`].
    pub late_acked_seqs: Vec<u32>,
    /// Count of sequences in this packet that were already acknowledged earlier.
    pub duplicate_ack_count: u32,
    /// Peer's updated highest acknowledged sequence number.
    pub latest_acked_seq: Option<u32>,
    /// Peer's updated highest acknowledged snapshot tick (usable as next delta baseline).
    pub latest_acked_baseline_tick: Option<u64>,
    /// Peer's updated 64-bit sliding ACK bitmap relative to `latest_acked_seq`.
    pub ack_bitfield: u64,
}

/// Per-peer timeout sweep result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTimeoutReport {
    pub peer_id: SnapshotAckPeerId,
    /// Sequence numbers newly marked [`SentSnapshotStatus::TimedOutLost`].
    pub timed_out_seqs: Vec<u32>,
    /// Corresponding snapshot ticks newly marked [`SentSnapshotStatus::TimedOutLost`].
    pub timed_out_ticks: Vec<u64>,
}

/// Aggregated timeout sweep result across all tracked peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeoutSweepReport {
    pub current_tick: u64,
    pub total_timed_out: usize,
    pub peers: Vec<PeerTimeoutReport>,
}

/// Read-only point-in-time snapshot of a single peer's ACK window state and pure-integer metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAckWindowSnapshot {
    pub peer_id: SnapshotAckPeerId,
    pub next_seq: u32,
    pub last_sent_seq: Option<u32>,
    pub last_sent_snapshot_tick: Option<u64>,
    pub latest_acked_seq: Option<u32>,
    pub latest_acked_baseline_tick: Option<u64>,
    pub ack_bitfield: u64,
    pub in_flight_count: usize,
    pub tracked_window_len: usize,
    pub total_sent: u64,
    pub total_acked: u64,
    pub total_late_acked: u64,
    pub total_lost: u64,
    pub total_timed_out: u64,
    pub total_evicted_lost: u64,
    pub total_duplicate_acks: u64,
    /// Cumulative ACK rate in basis points (`0..=10_000`).
    pub cumulative_ack_rate_bps: u32,
    /// Cumulative ACK rate in permille (`0..=1_000`).
    pub cumulative_ack_rate_permille: u32,
    /// Sliding-window ACK rate in basis points (`0..=10_000`).
    pub window_ack_rate_bps: u32,
    /// Sliding-window ACK rate in permille (`0..=1_000`).
    pub window_ack_rate_permille: u32,
    /// Sliding-window packet loss rate in basis points (`0..=10_000`).
    pub window_loss_rate_bps: u32,
    /// Sliding-window packet loss rate in permille (`0..=1_000`).
    pub window_loss_rate_permille: u32,
    pub last_rtt_ticks: Option<u64>,
    pub min_rtt_ticks: Option<u64>,
    pub max_rtt_ticks: Option<u64>,
    pub avg_rtt_ticks: Option<u64>,
}

/// Read-only global diagnostics across all peers in [`NetSnapshotDeltaAckWindowTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckWindowGlobalTelemetry {
    pub peer_count: usize,
    pub total_in_flight: usize,
    pub total_sent: u64,
    pub total_acked: u64,
    pub total_late_acked: u64,
    pub total_lost: u64,
    pub total_timed_out: u64,
    pub total_evicted_lost: u64,
    pub total_duplicate_acks: u64,
    /// Global cumulative ACK rate in basis points (`0..=10_000`).
    pub global_ack_rate_bps: u32,
    /// Global cumulative ACK rate in permille (`0..=1_000`).
    pub global_ack_rate_permille: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerAckWindowState {
    next_seq: u32,
    last_sent_seq: Option<u32>,
    last_sent_snapshot_tick: Option<u64>,
    last_sent_at_tick: Option<u64>,
    latest_acked_seq: Option<u32>,
    latest_acked_baseline_tick: Option<u64>,
    ack_bitfield: u64,
    window_records: BTreeMap<u32, SentSnapshotRecord>,
    recent_outcomes: VecDeque<bool>,
    total_sent: u64,
    total_acked: u64,
    total_late_acked: u64,
    total_lost: u64,
    total_timed_out: u64,
    total_evicted_lost: u64,
    total_duplicate_acks: u64,
    last_rtt_ticks: Option<u64>,
    min_rtt_ticks: Option<u64>,
    max_rtt_ticks: Option<u64>,
    rtt_sum_ticks: u64,
    rtt_sample_count: u64,
}

impl PeerAckWindowState {
    fn new() -> Self {
        Self {
            next_seq: 1,
            last_sent_seq: None,
            last_sent_snapshot_tick: None,
            last_sent_at_tick: None,
            latest_acked_seq: None,
            latest_acked_baseline_tick: None,
            ack_bitfield: 0,
            window_records: BTreeMap::new(),
            recent_outcomes: VecDeque::new(),
            total_sent: 0,
            total_acked: 0,
            total_late_acked: 0,
            total_lost: 0,
            total_timed_out: 0,
            total_evicted_lost: 0,
            total_duplicate_acks: 0,
            last_rtt_ticks: None,
            min_rtt_ticks: None,
            max_rtt_ticks: None,
            rtt_sum_ticks: 0,
            rtt_sample_count: 0,
        }
    }

    fn push_outcome(&mut self, acked: bool, max_window: usize) {
        if self.recent_outcomes.len() >= max_window {
            self.recent_outcomes.pop_front();
        }
        self.recent_outcomes.push_back(acked);
    }

    fn record_rtt_sample(&mut self, rtt_ticks: u64) {
        self.last_rtt_ticks = Some(rtt_ticks);
        self.min_rtt_ticks = Some(
            self.min_rtt_ticks
                .map_or(rtt_ticks, |prev| prev.min(rtt_ticks)),
        );
        self.max_rtt_ticks = Some(
            self.max_rtt_ticks
                .map_or(rtt_ticks, |prev| prev.max(rtt_ticks)),
        );
        self.rtt_sum_ticks = self.rtt_sum_ticks.saturating_add(rtt_ticks);
        self.rtt_sample_count = self.rtt_sample_count.saturating_add(1);
    }

    fn merge_ack_bitmap(&mut self, packet: RemoteAckPacket) {
        match self.latest_acked_seq {
            None => {
                self.latest_acked_seq = Some(packet.ack_seq);
                self.ack_bitfield = packet.ack_bitfield;
            }
            Some(current_head) if packet.ack_seq > current_head => {
                let delta = packet.ack_seq - current_head;
                let shifted_existing = if delta >= ACK_WINDOW_BITS {
                    0
                } else {
                    self.ack_bitfield << delta
                };
                let old_head_bit = if delta <= ACK_WINDOW_BITS {
                    1_u64 << (delta - 1)
                } else {
                    0
                };
                self.latest_acked_seq = Some(packet.ack_seq);
                self.ack_bitfield = shifted_existing | old_head_bit | packet.ack_bitfield;
            }
            Some(current_head) if packet.ack_seq == current_head => {
                self.ack_bitfield |= packet.ack_bitfield;
            }
            Some(current_head) => {
                let lag = current_head - packet.ack_seq;
                if lag <= ACK_WINDOW_BITS {
                    self.ack_bitfield |= 1_u64 << (lag - 1);
                    if lag < ACK_WINDOW_BITS {
                        self.ack_bitfield |= packet.ack_bitfield << lag;
                    }
                }
            }
        }
    }

    #[must_use]
    fn is_seq_acked(&self, seq: u32) -> bool {
        let Some(head) = self.latest_acked_seq else {
            return false;
        };
        if seq == 0 || seq > head {
            return false;
        }
        if seq == head {
            return true;
        }
        let delta = head - seq;
        if delta <= ACK_WINDOW_BITS {
            (self.ack_bitfield & (1_u64 << (delta - 1))) != 0
        } else {
            self.window_records
                .get(&seq)
                .is_some_and(|rec| rec.status == SentSnapshotStatus::Acknowledged)
        }
    }

    #[must_use]
    fn in_flight_count(&self) -> usize {
        self.window_records
            .values()
            .filter(|rec| rec.status == SentSnapshotStatus::InFlight)
            .count()
    }

    #[must_use]
    fn snapshot(&self, peer_id: SnapshotAckPeerId) -> PeerAckWindowSnapshot {
        let cumulative_resolved = self.total_acked.saturating_add(self.total_lost);
        let cumulative_ack_rate_bps =
            ratio_scaled(self.total_acked, cumulative_resolved, ACK_RATE_BPS_SCALE);
        let cumulative_ack_rate_permille = ratio_scaled(
            self.total_acked,
            cumulative_resolved,
            ACK_RATE_PERMILLE_SCALE,
        );

        let window_total = self.recent_outcomes.len() as u64;
        let window_acked = self.recent_outcomes.iter().filter(|&&ok| ok).count() as u64;
        let window_ack_rate_bps = ratio_scaled(window_acked, window_total, ACK_RATE_BPS_SCALE);
        let window_ack_rate_permille =
            ratio_scaled(window_acked, window_total, ACK_RATE_PERMILLE_SCALE);
        let window_loss_rate_bps = if window_total == 0 {
            0
        } else {
            ACK_RATE_BPS_SCALE.saturating_sub(window_ack_rate_bps)
        };
        let window_loss_rate_permille = if window_total == 0 {
            0
        } else {
            ACK_RATE_PERMILLE_SCALE.saturating_sub(window_ack_rate_permille)
        };

        let avg_rtt_ticks = self.rtt_sum_ticks.checked_div(self.rtt_sample_count);

        PeerAckWindowSnapshot {
            peer_id,
            next_seq: self.next_seq,
            last_sent_seq: self.last_sent_seq,
            last_sent_snapshot_tick: self.last_sent_snapshot_tick,
            latest_acked_seq: self.latest_acked_seq,
            latest_acked_baseline_tick: self.latest_acked_baseline_tick,
            ack_bitfield: self.ack_bitfield,
            in_flight_count: self.in_flight_count(),
            tracked_window_len: self.window_records.len(),
            total_sent: self.total_sent,
            total_acked: self.total_acked,
            total_late_acked: self.total_late_acked,
            total_lost: self.total_lost,
            total_timed_out: self.total_timed_out,
            total_evicted_lost: self.total_evicted_lost,
            total_duplicate_acks: self.total_duplicate_acks,
            cumulative_ack_rate_bps,
            cumulative_ack_rate_permille,
            window_ack_rate_bps,
            window_ack_rate_permille,
            window_loss_rate_bps,
            window_loss_rate_permille,
            last_rtt_ticks: self.last_rtt_ticks,
            min_rtt_ticks: self.min_rtt_ticks,
            max_rtt_ticks: self.max_rtt_ticks,
            avg_rtt_ticks,
        }
    }
}

#[derive(Debug, Clone)]
struct AckWindowPieSnapshot {
    config: AckWindowConfig,
    peers: BTreeMap<SnapshotAckPeerId, PeerAckWindowState>,
}

/// Pure-integer, deterministic multi-peer network snapshot delta ACK sliding-window tracker.
///
/// Tracks per-peer transmitted snapshot sequences, 64-bit ACK bitfields, latest acknowledged
/// delta baseline ticks, timeout loss marking, expired frame cleanup, and integer permille/bps
/// confirmation rates with full [`PieParticipant`] snapshot/rollback support.
#[derive(Debug, Clone, Default)]
pub struct NetSnapshotDeltaAckWindowTracker {
    config: AckWindowConfig,
    peers: BTreeMap<SnapshotAckPeerId, PeerAckWindowState>,
    pie_snapshot: Option<Box<AckWindowPieSnapshot>>,
}

impl NetSnapshotDeltaAckWindowTracker {
    /// Creates a new tracker with the validated `config`.
    pub fn new(config: AckWindowConfig) -> Result<Self, AckWindowError> {
        config.validate()?;
        Ok(Self {
            config,
            peers: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> AckWindowConfig {
        self.config
    }

    /// Registers a new remote peer session window.
    pub fn register_peer(&mut self, peer_id: SnapshotAckPeerId) -> Result<(), AckWindowError> {
        if self.peers.contains_key(&peer_id) {
            return Err(AckWindowError::PeerAlreadyRegistered { peer_id });
        }
        if self.peers.len() >= self.config.max_peers {
            return Err(AckWindowError::PeerCapacityExceeded {
                peer_id,
                max_peers: self.config.max_peers,
            });
        }
        self.peers.insert(peer_id, PeerAckWindowState::new());
        Ok(())
    }

    /// Removes a peer session window, returning `true` if the peer existed.
    pub fn unregister_peer(&mut self, peer_id: SnapshotAckPeerId) -> bool {
        self.peers.remove(&peer_id).is_some()
    }

    /// Returns `true` if `peer_id` is currently registered.
    #[must_use]
    pub fn has_peer(&self, peer_id: SnapshotAckPeerId) -> bool {
        self.peers.contains_key(&peer_id)
    }

    /// Returns the number of registered peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Returns all registered peer IDs in deterministic ascending order.
    #[must_use]
    pub fn peer_ids(&self) -> Vec<SnapshotAckPeerId> {
        self.peers.keys().copied().collect()
    }

    /// Clears all tracked peer state while preserving the active configuration.
    pub fn clear(&mut self) {
        self.peers.clear();
    }

    /// Records a transmitted delta snapshot for `peer_id` and assigns its next sequence number.
    ///
    /// If the peer's 64-entry active window is full, the oldest entry is evicted; if that evicted
    /// entry was still [`SentSnapshotStatus::InFlight`], it is counted as lost.
    pub fn record_sent_snapshot(
        &mut self,
        peer_id: SnapshotAckPeerId,
        snapshot_tick: u64,
        base_tick: Option<u64>,
        sent_at_tick: u64,
        payload_bytes: u32,
    ) -> Result<SentSnapshotRecord, AckWindowError> {
        let stats_window_size = self.config.stats_window_size;
        let peer = self
            .peers
            .get_mut(&peer_id)
            .ok_or(AckWindowError::PeerNotFound { peer_id })?;

        if let Some(last_snap) = peer.last_sent_snapshot_tick
            && snapshot_tick <= last_snap
        {
            return Err(AckWindowError::NonMonotonicSnapshotTick {
                peer_id,
                snapshot_tick,
                last_sent_snapshot_tick: last_snap,
            });
        }
        if let Some(last_send) = peer.last_sent_at_tick
            && sent_at_tick < last_send
        {
            return Err(AckWindowError::NonMonotonicSendTick {
                peer_id,
                sent_at_tick,
                last_sent_at_tick: last_send,
            });
        }

        let seq = peer.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or(AckWindowError::SequenceExhausted { peer_id })?;

        // Enforce 64-entry sliding window capacity deterministically.
        while peer.window_records.len() >= ACK_WINDOW_BITS as usize {
            if let Some((_, evicted)) = peer.window_records.pop_first()
                && evicted.status == SentSnapshotStatus::InFlight
            {
                peer.total_lost = peer.total_lost.saturating_add(1);
                peer.total_evicted_lost = peer.total_evicted_lost.saturating_add(1);
                peer.push_outcome(false, stats_window_size);
            }
        }

        let record = SentSnapshotRecord {
            seq,
            snapshot_tick,
            base_tick,
            sent_at_tick,
            payload_bytes,
            status: SentSnapshotStatus::InFlight,
            acked_at_tick: None,
        };

        peer.window_records.insert(seq, record);
        peer.next_seq = next_seq;
        peer.last_sent_seq = Some(seq);
        peer.last_sent_snapshot_tick = Some(snapshot_tick);
        peer.last_sent_at_tick = Some(sent_at_tick);
        peer.total_sent = peer.total_sent.saturating_add(1);

        Ok(record)
    }

    /// Processes an incoming [`RemoteAckPacket`] for `peer_id` at `received_at_tick`.
    pub fn process_ack(
        &mut self,
        peer_id: SnapshotAckPeerId,
        packet: RemoteAckPacket,
        received_at_tick: u64,
    ) -> Result<AckProcessOutcome, AckWindowError> {
        let stats_window_size = self.config.stats_window_size;
        let allow_late = self.config.allow_late_ack_baseline_advance;
        let peer = self
            .peers
            .get_mut(&peer_id)
            .ok_or(AckWindowError::PeerNotFound { peer_id })?;

        if packet.ack_seq == 0 {
            return Err(AckWindowError::InvalidAckPacket {
                peer_id,
                ack_seq: packet.ack_seq,
                reason: "ack_seq must be >= 1",
            });
        }
        let Some(last_sent_seq) = peer.last_sent_seq else {
            return Err(AckWindowError::InvalidAckPacket {
                peer_id,
                ack_seq: packet.ack_seq,
                reason: "no snapshots have been sent to this peer",
            });
        };
        if packet.ack_seq > last_sent_seq {
            return Err(AckWindowError::InvalidAckPacket {
                peer_id,
                ack_seq: packet.ack_seq,
                reason: "ack_seq exceeds last sent sequence",
            });
        }

        peer.merge_ack_bitmap(packet);

        let mut newly_acked_seqs = Vec::new();
        let mut late_acked_seqs = Vec::new();
        let mut duplicate_ack_count: u32 = 0;

        let mut new_rtt_samples: Vec<u64> = Vec::new();
        let mut newly_acked_count: u64 = 0;

        for (&seq, record) in &mut peer.window_records {
            if !packet.acknowledges(seq) {
                continue;
            }
            match record.status {
                SentSnapshotStatus::InFlight => {
                    record.status = SentSnapshotStatus::Acknowledged;
                    record.acked_at_tick = Some(received_at_tick);
                    newly_acked_seqs.push(seq);
                    newly_acked_count = newly_acked_count.saturating_add(1);
                    new_rtt_samples.push(received_at_tick.saturating_sub(record.sent_at_tick));
                    if peer
                        .latest_acked_baseline_tick
                        .is_none_or(|prev| record.snapshot_tick > prev)
                    {
                        peer.latest_acked_baseline_tick = Some(record.snapshot_tick);
                    }
                }
                SentSnapshotStatus::TimedOutLost => {
                    if allow_late {
                        record.status = SentSnapshotStatus::Acknowledged;
                        record.acked_at_tick = Some(received_at_tick);
                        late_acked_seqs.push(seq);
                        peer.total_late_acked = peer.total_late_acked.saturating_add(1);
                        if peer
                            .latest_acked_baseline_tick
                            .is_none_or(|prev| record.snapshot_tick > prev)
                        {
                            peer.latest_acked_baseline_tick = Some(record.snapshot_tick);
                        }
                    }
                }
                SentSnapshotStatus::Acknowledged => {
                    duplicate_ack_count = duplicate_ack_count.saturating_add(1);
                    peer.total_duplicate_acks = peer.total_duplicate_acks.saturating_add(1);
                }
                SentSnapshotStatus::EvictedLost => {}
            }
        }

        peer.total_acked = peer.total_acked.saturating_add(newly_acked_count);
        for _ in 0..newly_acked_count {
            peer.push_outcome(true, stats_window_size);
        }
        for rtt in new_rtt_samples {
            peer.record_rtt_sample(rtt);
        }

        Ok(AckProcessOutcome {
            peer_id,
            newly_acked_seqs,
            late_acked_seqs,
            duplicate_ack_count,
            latest_acked_seq: peer.latest_acked_seq,
            latest_acked_baseline_tick: peer.latest_acked_baseline_tick,
            ack_bitfield: peer.ack_bitfield,
        })
    }

    /// Marks in-flight snapshots older than `ack_timeout_ticks` as lost for a single peer.
    pub fn sweep_peer_timeouts(
        &mut self,
        peer_id: SnapshotAckPeerId,
        current_tick: u64,
    ) -> Result<PeerTimeoutReport, AckWindowError> {
        let timeout_ticks = self.config.ack_timeout_ticks;
        let stats_window_size = self.config.stats_window_size;
        let peer = self
            .peers
            .get_mut(&peer_id)
            .ok_or(AckWindowError::PeerNotFound { peer_id })?;

        let mut timed_out_seqs = Vec::new();
        let mut timed_out_ticks = Vec::new();
        let mut newly_lost: u64 = 0;

        for record in peer.window_records.values_mut() {
            if record.status == SentSnapshotStatus::InFlight
                && current_tick.saturating_sub(record.sent_at_tick) >= timeout_ticks
            {
                record.status = SentSnapshotStatus::TimedOutLost;
                timed_out_seqs.push(record.seq);
                timed_out_ticks.push(record.snapshot_tick);
                newly_lost = newly_lost.saturating_add(1);
            }
        }

        if newly_lost > 0 {
            peer.total_lost = peer.total_lost.saturating_add(newly_lost);
            peer.total_timed_out = peer.total_timed_out.saturating_add(newly_lost);
            for _ in 0..newly_lost {
                peer.push_outcome(false, stats_window_size);
            }
        }

        Ok(PeerTimeoutReport {
            peer_id,
            timed_out_seqs,
            timed_out_ticks,
        })
    }

    /// Sweeps all registered peers in deterministic order and marks timed-out frames as lost.
    pub fn sweep_timeouts(&mut self, current_tick: u64) -> TimeoutSweepReport {
        let peer_ids = self.peer_ids();
        let mut total_timed_out = 0_usize;
        let mut peers = Vec::new();

        for peer_id in peer_ids {
            if let Ok(report) = self.sweep_peer_timeouts(peer_id, current_tick)
                && !report.timed_out_seqs.is_empty()
            {
                total_timed_out = total_timed_out.saturating_add(report.timed_out_seqs.len());
                peers.push(report);
            }
        }

        TimeoutSweepReport {
            current_tick,
            total_timed_out,
            peers,
        }
    }

    /// Prunes expired unacknowledged frames across all peers at `current_tick`.
    ///
    /// First marks any newly timed-out in-flight frames as lost, then removes all
    /// [`SentSnapshotStatus::TimedOutLost`] records whose age from `sent_at_tick` is at least
    /// `ack_timeout_ticks.saturating_add(retention_ticks)`.
    /// Returns the total number of removed window records.
    pub fn prune_expired_unacked(&mut self, current_tick: u64, retention_ticks: u64) -> usize {
        let _ = self.sweep_timeouts(current_tick);
        let cutoff_age = self
            .config
            .ack_timeout_ticks
            .saturating_add(retention_ticks);
        let mut removed = 0_usize;

        for peer in self.peers.values_mut() {
            let before = peer.window_records.len();
            peer.window_records.retain(|_, rec| {
                !(rec.status == SentSnapshotStatus::TimedOutLost
                    && current_tick.saturating_sub(rec.sent_at_tick) >= cutoff_age)
            });
            removed = removed.saturating_add(before.saturating_sub(peer.window_records.len()));
        }

        removed
    }

    /// Returns the latest acknowledged simulation snapshot tick for `peer_id`, suitable as the
    /// delta encoding baseline for the next outbound snapshot.
    #[must_use]
    pub fn latest_baseline_tick(&self, peer_id: SnapshotAckPeerId) -> Option<u64> {
        self.peers
            .get(&peer_id)
            .and_then(|peer| peer.latest_acked_baseline_tick)
    }

    /// Returns the highest acknowledged sequence number for `peer_id`.
    #[must_use]
    pub fn latest_acked_seq(&self, peer_id: SnapshotAckPeerId) -> Option<u32> {
        self.peers
            .get(&peer_id)
            .and_then(|peer| peer.latest_acked_seq)
    }

    /// Returns the current 64-bit sliding ACK bitmap for `peer_id`.
    #[must_use]
    pub fn ack_bitfield(&self, peer_id: SnapshotAckPeerId) -> Option<u64> {
        self.peers.get(&peer_id).map(|peer| peer.ack_bitfield)
    }

    /// Checks whether `seq` is marked acknowledged for `peer_id`.
    #[must_use]
    pub fn is_seq_acked(&self, peer_id: SnapshotAckPeerId, seq: u32) -> Option<bool> {
        self.peers.get(&peer_id).map(|peer| peer.is_seq_acked(seq))
    }

    /// Returns the stored record for a specific sequence number if still in the peer's window.
    #[must_use]
    pub fn sent_record(&self, peer_id: SnapshotAckPeerId, seq: u32) -> Option<SentSnapshotRecord> {
        self.peers
            .get(&peer_id)
            .and_then(|peer| peer.window_records.get(&seq).copied())
    }

    /// Returns all currently tracked window records for `peer_id` in ascending sequence order.
    #[must_use]
    pub fn window_records(&self, peer_id: SnapshotAckPeerId) -> Option<Vec<SentSnapshotRecord>> {
        self.peers
            .get(&peer_id)
            .map(|peer| peer.window_records.values().copied().collect())
    }

    /// Returns the number of currently in-flight snapshots for `peer_id`.
    #[must_use]
    pub fn in_flight_count(&self, peer_id: SnapshotAckPeerId) -> Option<usize> {
        self.peers
            .get(&peer_id)
            .map(PeerAckWindowState::in_flight_count)
    }

    /// Returns a point-in-time snapshot of a peer's ACK window state and pure-integer statistics.
    #[must_use]
    pub fn peer_snapshot(&self, peer_id: SnapshotAckPeerId) -> Option<PeerAckWindowSnapshot> {
        self.peers.get(&peer_id).map(|peer| peer.snapshot(peer_id))
    }

    /// Returns aggregated pure-integer telemetry across all registered peers.
    #[must_use]
    pub fn global_telemetry(&self) -> AckWindowGlobalTelemetry {
        let mut total_in_flight = 0_usize;
        let mut total_sent = 0_u64;
        let mut total_acked = 0_u64;
        let mut total_late_acked = 0_u64;
        let mut total_lost = 0_u64;
        let mut total_timed_out = 0_u64;
        let mut total_evicted_lost = 0_u64;
        let mut total_duplicate_acks = 0_u64;

        for peer in self.peers.values() {
            total_in_flight = total_in_flight.saturating_add(peer.in_flight_count());
            total_sent = total_sent.saturating_add(peer.total_sent);
            total_acked = total_acked.saturating_add(peer.total_acked);
            total_late_acked = total_late_acked.saturating_add(peer.total_late_acked);
            total_lost = total_lost.saturating_add(peer.total_lost);
            total_timed_out = total_timed_out.saturating_add(peer.total_timed_out);
            total_evicted_lost = total_evicted_lost.saturating_add(peer.total_evicted_lost);
            total_duplicate_acks = total_duplicate_acks.saturating_add(peer.total_duplicate_acks);
        }

        let total_resolved = total_acked.saturating_add(total_lost);
        let global_ack_rate_bps = ratio_scaled(total_acked, total_resolved, ACK_RATE_BPS_SCALE);
        let global_ack_rate_permille =
            ratio_scaled(total_acked, total_resolved, ACK_RATE_PERMILLE_SCALE);

        AckWindowGlobalTelemetry {
            peer_count: self.peers.len(),
            total_in_flight,
            total_sent,
            total_acked,
            total_late_acked,
            total_lost,
            total_timed_out,
            total_evicted_lost,
            total_duplicate_acks,
            global_ack_rate_bps,
            global_ack_rate_permille,
        }
    }

    /// Computes a domain-separated deterministic `blake3` digest over the entire tracker state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NET_SNAPSHOT_DELTA_ACK_WINDOW_TRACKER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_peers as u64);
        hasher.write_u64(self.config.ack_timeout_ticks);
        hasher.write_u64(self.config.stats_window_size as u64);
        hasher.write_bool(self.config.allow_late_ack_baseline_advance);

        hasher.write_u64(self.peers.len() as u64);
        for (&peer_id, peer) in &self.peers {
            hasher.write_u64(peer_id.raw());
            hasher.write_u32(peer.next_seq);
            write_opt_u32(&mut hasher, peer.last_sent_seq);
            write_opt_u64(&mut hasher, peer.last_sent_snapshot_tick);
            write_opt_u64(&mut hasher, peer.last_sent_at_tick);
            write_opt_u32(&mut hasher, peer.latest_acked_seq);
            write_opt_u64(&mut hasher, peer.latest_acked_baseline_tick);
            hasher.write_u64(peer.ack_bitfield);

            hasher.write_u64(peer.window_records.len() as u64);
            for rec in peer.window_records.values() {
                hasher.write_u32(rec.seq);
                hasher.write_u64(rec.snapshot_tick);
                write_opt_u64(&mut hasher, rec.base_tick);
                hasher.write_u64(rec.sent_at_tick);
                hasher.write_u32(rec.payload_bytes);
                hasher.write_bytes(&[rec.status.discriminant()]);
                write_opt_u64(&mut hasher, rec.acked_at_tick);
            }

            hasher.write_u64(peer.recent_outcomes.len() as u64);
            for &acked in &peer.recent_outcomes {
                hasher.write_bool(acked);
            }

            hasher.write_u64(peer.total_sent);
            hasher.write_u64(peer.total_acked);
            hasher.write_u64(peer.total_late_acked);
            hasher.write_u64(peer.total_lost);
            hasher.write_u64(peer.total_timed_out);
            hasher.write_u64(peer.total_evicted_lost);
            hasher.write_u64(peer.total_duplicate_acks);
            write_opt_u64(&mut hasher, peer.last_rtt_ticks);
            write_opt_u64(&mut hasher, peer.min_rtt_ticks);
            write_opt_u64(&mut hasher, peer.max_rtt_ticks);
            hasher.write_u64(peer.rtt_sum_ticks);
            hasher.write_u64(peer.rtt_sample_count);
        }

        hasher.finalize()
    }

    /// Alias for [`Self::state_digest`] matching crate-wide hashing conventions.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    /// Returns the lowercase hexadecimal encoding of [`Self::state_digest`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }
}

impl PieParticipant for NetSnapshotDeltaAckWindowTracker {
    fn participant_name(&self) -> &'static str {
        "net_snapshot_delta_ack_window_tracker"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(AckWindowPieSnapshot {
            config: self.config,
            peers: self.peers.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.peers = snapshot.peers;
        } else {
            self.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[inline]
fn ratio_scaled(numerator: u64, denominator: u64, scale: u32) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (u128::from(numerator) * u128::from(scale)) / u128::from(denominator);
    u32::try_from(scaled).unwrap_or(scale)
}

#[inline]
fn write_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u32(v);
        }
        None => hasher.write_bool(false),
    }
}

#[inline]
fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => hasher.write_bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> AckWindowConfig {
        AckWindowConfig {
            max_peers: 8,
            ack_timeout_ticks: 10,
            stats_window_size: 16,
            allow_late_ack_baseline_advance: true,
        }
    }

    #[test]
    fn config_validation_rejects_out_of_bounds_values() {
        let mut cfg = test_config();
        cfg.max_peers = 0;
        assert!(matches!(
            NetSnapshotDeltaAckWindowTracker::new(cfg),
            Err(AckWindowError::InvalidConfig {
                field: "max_peers",
                ..
            })
        ));

        let mut cfg = test_config();
        cfg.ack_timeout_ticks = 0;
        assert!(matches!(
            NetSnapshotDeltaAckWindowTracker::new(cfg),
            Err(AckWindowError::InvalidConfig {
                field: "ack_timeout_ticks",
                ..
            })
        ));

        let mut cfg = test_config();
        cfg.stats_window_size = MAX_ALLOWED_ACK_HISTORY_WINDOW_SIZE + 1;
        assert!(matches!(
            NetSnapshotDeltaAckWindowTracker::new(cfg),
            Err(AckWindowError::InvalidConfig {
                field: "stats_window_size",
                ..
            })
        ));
    }

    #[test]
    fn sliding_64bit_ack_bitmap_handles_gaps_and_out_of_order_packets() {
        let mut tracker = NetSnapshotDeltaAckWindowTracker::new(test_config()).unwrap();
        let peer = SnapshotAckPeerId::new(1);
        tracker.register_peer(peer).unwrap();

        for i in 1..=5_u64 {
            tracker
                .record_sent_snapshot(peer, i * 10, None, i, 128)
                .unwrap();
        }

        // Ack seq 4 with seq 2 also confirmed (delta = 2 => bit 1), seq 3 missing.
        let out1 = tracker
            .process_ack(peer, RemoteAckPacket::new(4, 1_u64 << 1), 6)
            .unwrap();
        assert_eq!(out1.newly_acked_seqs, vec![2, 4]);
        assert_eq!(out1.latest_acked_seq, Some(4));
        assert_eq!(out1.latest_acked_baseline_tick, Some(40));
        assert_eq!(tracker.is_seq_acked(peer, 4), Some(true));
        assert_eq!(tracker.is_seq_acked(peer, 3), Some(false));
        assert_eq!(tracker.is_seq_acked(peer, 2), Some(true));
        assert_eq!(tracker.is_seq_acked(peer, 1), Some(false));

        // Out-of-order ACK arrives for seq 3 with seq 1 confirmed (delta = 2 => bit 1).
        let out2 = tracker
            .process_ack(peer, RemoteAckPacket::new(3, 1_u64 << 1), 7)
            .unwrap();
        assert_eq!(out2.newly_acked_seqs, vec![1, 3]);
        assert_eq!(out2.latest_acked_seq, Some(4));
        assert_eq!(out2.latest_acked_baseline_tick, Some(40));
        assert_eq!(tracker.is_seq_acked(peer, 1), Some(true));
        assert_eq!(tracker.is_seq_acked(peer, 2), Some(true));
        assert_eq!(tracker.is_seq_acked(peer, 3), Some(true));
        assert_eq!(tracker.is_seq_acked(peer, 4), Some(true));
        assert_eq!(tracker.ack_bitfield(peer), Some(0b111));
    }

    #[test]
    fn timeout_and_prune_update_integer_rates_accurately() {
        let mut tracker = NetSnapshotDeltaAckWindowTracker::new(test_config()).unwrap();
        let peer = SnapshotAckPeerId::new(7);
        tracker.register_peer(peer).unwrap();

        tracker
            .record_sent_snapshot(peer, 100, None, 10, 200)
            .unwrap();
        tracker
            .record_sent_snapshot(peer, 101, Some(100), 11, 150)
            .unwrap();
        tracker
            .record_sent_snapshot(peer, 102, Some(100), 12, 150)
            .unwrap();
        tracker
            .record_sent_snapshot(peer, 103, Some(100), 13, 150)
            .unwrap();

        // Confirm seq 1 and seq 3 (2 acked).
        tracker
            .process_ack(peer, RemoteAckPacket::new(3, 1_u64 << 1), 15)
            .unwrap();

        // At tick 23, seq 2 (sent 11, age 12 >= 10) and seq 4 (sent 13, age 10 >= 10) time out.
        let report = tracker.sweep_timeouts(23);
        assert_eq!(report.total_timed_out, 2);
        assert_eq!(report.peers[0].timed_out_seqs, vec![2, 4]);

        let snap = tracker.peer_snapshot(peer).unwrap();
        assert_eq!(snap.total_acked, 2);
        assert_eq!(snap.total_lost, 2);
        assert_eq!(snap.cumulative_ack_rate_bps, 5_000);
        assert_eq!(snap.cumulative_ack_rate_permille, 500);
        assert_eq!(snap.window_ack_rate_bps, 5_000);
        assert_eq!(snap.window_loss_rate_bps, 5_000);
        assert_eq!(snap.window_ack_rate_permille, 500);
        assert_eq!(snap.window_loss_rate_permille, 500);

        // Prune expired unacked records with 5-tick retention at tick 28.
        let pruned = tracker.prune_expired_unacked(28, 5);
        assert_eq!(pruned, 2);
        assert_eq!(tracker.sent_record(peer, 2), None);
        assert_eq!(tracker.sent_record(peer, 4), None);
        assert!(tracker.sent_record(peer, 1).is_some());
        assert!(tracker.sent_record(peer, 3).is_some());
    }
}
