use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for BLAKE3 state hashing of [`ReliableOrderedChannelMux`].
pub const RELIABLE_ORDERED_CHANNEL_HASH_DOMAIN: &[u8] = b"unbound.net.reliable_ordered_channel.v1";

/// Default maximum message payload size in bytes (64 KiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Hard ceiling for configured maximum message payload size in bytes (16 MiB).
pub const MAX_ALLOWED_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum payload bytes carried per wire fragment.
pub const DEFAULT_MTU_FRAGMENT_BYTES: usize = 1_200;
/// Hard ceiling for configured MTU fragment payload size in bytes.
pub const MAX_ALLOWED_MTU_FRAGMENT_BYTES: usize = 65_535;

/// Default maximum in-flight messages per channel send window.
pub const DEFAULT_SEND_WINDOW_SIZE: u16 = 64;
/// Default maximum buffered messages per channel receive window.
pub const DEFAULT_RECV_WINDOW_SIZE: u16 = 64;
/// Hard ceiling for send/receive window size.
pub const MAX_ALLOWED_WINDOW_SIZE: u16 = 256;

/// Default logical-tick retransmission timeout.
pub const DEFAULT_RTO_TICKS: u32 = 12;
/// Hard ceiling for logical-tick retransmission timeout.
pub const MAX_ALLOWED_RTO_TICKS: u32 = 60_000;

/// Default maximum retransmission attempts per fragment before channel degradation.
pub const DEFAULT_MAX_RETRANSMITS: u8 = 8;
/// Hard ceiling for maximum retransmission attempts per fragment.
pub const MAX_ALLOWED_RETRANSMITS: u8 = 64;

/// Default maximum isolated logical channels per multiplexer.
pub const DEFAULT_MAX_CHANNELS: usize = 16;
/// Hard ceiling for logical channels (`ChannelId(u8)` address space).
pub const MAX_ALLOWED_CHANNELS: usize = 256;

/// Logical channel identifier used to isolate reliable ordered streams against
/// cross-channel head-of-line blocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ChannelId(pub u8);

impl ChannelId {
    /// Creates a new [`ChannelId`].
    #[must_use]
    pub const fn new(id: u8) -> Self {
        Self(id)
    }

    /// Returns the underlying `u8` channel identifier.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ch:{}", self.0)
    }
}

/// Wrapping 32-bit message sequence number with RFC 1982 serial-number arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MessageSeq(pub u32);

impl MessageSeq {
    /// Creates a new [`MessageSeq`].
    #[must_use]
    pub const fn new(seq: u32) -> Self {
        Self(seq)
    }

    /// Returns the underlying `u32` sequence number.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Wrapping addition by `rhs`.
    #[must_use]
    pub const fn wrapping_add(self, rhs: u32) -> Self {
        Self(self.0.wrapping_add(rhs))
    }

    /// Wrapping subtraction `self - rhs`.
    #[must_use]
    pub const fn wrapping_sub(self, rhs: Self) -> u32 {
        self.0.wrapping_sub(rhs.0)
    }

    /// Signed serial-number distance `self - base` in `[-2^31, 2^31 - 1]`.
    #[must_use]
    pub const fn signed_distance(self, base: Self) -> i32 {
        self.0.wrapping_sub(base.0) as i32
    }

    /// Returns `true` if `self` is strictly after `other` in modular 32-bit order.
    #[must_use]
    pub const fn is_after(self, other: Self) -> bool {
        self.signed_distance(other) > 0
    }

    /// Returns `true` if `self` is strictly before `other` in modular 32-bit order.
    #[must_use]
    pub const fn is_before(self, other: Self) -> bool {
        self.signed_distance(other) < 0
    }
}

impl fmt::Display for MessageSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "seq:{}", self.0)
    }
}

/// Zero-based fragment index within a fragmented message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FragmentIndex(pub u16);

impl FragmentIndex {
    /// Creates a new [`FragmentIndex`].
    #[must_use]
    pub const fn new(index: u16) -> Self {
        Self(index)
    }

    /// Returns the underlying `u16` fragment index.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

impl fmt::Display for FragmentIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "frag:{}", self.0)
    }
}

/// Configuration for [`ReliableOrderedChannelMux`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelConfig {
    pub max_payload_bytes: usize,
    pub mtu_fragment_bytes: usize,
    pub send_window_size: u16,
    pub recv_window_size: u16,
    pub rto_ticks: u32,
    pub max_retransmits: u8,
    pub max_channels: usize,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            mtu_fragment_bytes: DEFAULT_MTU_FRAGMENT_BYTES,
            send_window_size: DEFAULT_SEND_WINDOW_SIZE,
            recv_window_size: DEFAULT_RECV_WINDOW_SIZE,
            rto_ticks: DEFAULT_RTO_TICKS,
            max_retransmits: DEFAULT_MAX_RETRANSMITS,
            max_channels: DEFAULT_MAX_CHANNELS,
        }
    }
}

impl ChannelConfig {
    /// Validates all configuration bounds and invariants.
    pub fn validate(&self) -> Result<(), ChannelError> {
        if self.mtu_fragment_bytes == 0 || self.mtu_fragment_bytes > MAX_ALLOWED_MTU_FRAGMENT_BYTES
        {
            return Err(ChannelError::InvalidConfig {
                field: "mtu_fragment_bytes",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_MTU_FRAGMENT_BYTES}, got {}",
                    self.mtu_fragment_bytes
                ),
            });
        }
        if self.max_payload_bytes == 0 || self.max_payload_bytes > MAX_ALLOWED_PAYLOAD_BYTES {
            return Err(ChannelError::InvalidConfig {
                field: "max_payload_bytes",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_PAYLOAD_BYTES}, got {}",
                    self.max_payload_bytes
                ),
            });
        }
        let max_frags = self.max_payload_bytes.div_ceil(self.mtu_fragment_bytes);
        if max_frags > usize::from(u16::MAX) {
            return Err(ChannelError::InvalidConfig {
                field: "max_payload_bytes",
                reason: format!(
                    "max_payload_bytes / mtu_fragment_bytes requires {max_frags} fragments, exceeding u16::MAX ({})",
                    u16::MAX
                ),
            });
        }
        if self.send_window_size == 0 || self.send_window_size > MAX_ALLOWED_WINDOW_SIZE {
            return Err(ChannelError::InvalidConfig {
                field: "send_window_size",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_WINDOW_SIZE}, got {}",
                    self.send_window_size
                ),
            });
        }
        if self.recv_window_size == 0 || self.recv_window_size > MAX_ALLOWED_WINDOW_SIZE {
            return Err(ChannelError::InvalidConfig {
                field: "recv_window_size",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_WINDOW_SIZE}, got {}",
                    self.recv_window_size
                ),
            });
        }
        if self.rto_ticks == 0 || self.rto_ticks > MAX_ALLOWED_RTO_TICKS {
            return Err(ChannelError::InvalidConfig {
                field: "rto_ticks",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_RTO_TICKS}, got {}",
                    self.rto_ticks
                ),
            });
        }
        if self.max_retransmits > MAX_ALLOWED_RETRANSMITS {
            return Err(ChannelError::InvalidConfig {
                field: "max_retransmits",
                reason: format!(
                    "must be in 0..={MAX_ALLOWED_RETRANSMITS}, got {}",
                    self.max_retransmits
                ),
            });
        }
        if self.max_channels == 0 || self.max_channels > MAX_ALLOWED_CHANNELS {
            return Err(ChannelError::InvalidConfig {
                field: "max_channels",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_CHANNELS}, got {}",
                    self.max_channels
                ),
            });
        }
        Ok(())
    }

    #[must_use]
    fn max_fragments_per_message(&self) -> u16 {
        let count = self
            .max_payload_bytes
            .div_ceil(self.mtu_fragment_bytes)
            .max(1)
            .min(usize::from(u16::MAX));
        count as u16
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.max_payload_bytes as u64);
        hasher.write_u64(self.mtu_fragment_bytes as u64);
        hasher.write_u32(u32::from(self.send_window_size));
        hasher.write_u32(u32::from(self.recv_window_size));
        hasher.write_u32(self.rto_ticks);
        hasher.write_u32(u32::from(self.max_retransmits));
        hasher.write_u64(self.max_channels as u64);
    }
}

/// Wire-level fragmented packet with piggybacked cumulative ACK and 64-bit SACK bitmap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePacket {
    pub channel_id: ChannelId,
    pub seq: MessageSeq,
    pub frag_idx: FragmentIndex,
    pub frag_total: u16,
    pub ack_base: MessageSeq,
    pub sack_bitmap: u64,
    pub payload: Vec<u8>,
}

/// Per-channel cumulative ACK and 64-bit SACK bitmap snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelAckState {
    pub channel_id: ChannelId,
    pub ack_base: MessageSeq,
    pub sack_bitmap: u64,
}

/// Operational health of an isolated logical channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelHealth {
    /// Channel is healthy and accepting sends/receives.
    #[default]
    Active,
    /// Channel exceeded `max_retransmits` on an in-flight fragment and dropped its send queue.
    Disconnected,
}

impl ChannelHealth {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Active => 0,
            Self::Disconnected => 1,
        }
    }
}

/// Explicit degradation/disconnect event emitted when a channel exceeds retransmission bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelEvent {
    /// A fragment reached `max_retransmits`; the channel transitioned to
    /// [`ChannelHealth::Disconnected`] and flushed its unacknowledged send queue.
    Disconnected {
        channel_id: ChannelId,
        seq: MessageSeq,
        frag_idx: FragmentIndex,
        retransmits: u8,
        tick: u64,
    },
}

impl ChannelEvent {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Disconnected {
                channel_id,
                seq,
                frag_idx,
                retransmits,
                tick,
            } => {
                hasher.write_u32(1);
                hasher.write_u32(u32::from(channel_id.0));
                hasher.write_u32(seq.0);
                hasher.write_u32(u32::from(frag_idx.0));
                hasher.write_u32(u32::from(retransmits));
                hasher.write_u64(tick);
            }
        }
    }
}

/// Result returned when ingesting an incoming [`WirePacket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveOutcome {
    /// Newly reassembled messages delivered in strict sequence order on this channel.
    pub delivered: Vec<Vec<u8>>,
    /// Updated cumulative ACK base for this channel (`recv_next_seq`).
    pub ack_base: MessageSeq,
    /// Updated 64-bit SACK bitmap for sequences `[ack_base + 1 ..= ack_base + 64]`.
    pub sack_bitmap: u64,
    /// Number of local in-flight messages newly acknowledged by this packet's piggybacked ACK/SACK.
    pub newly_acked: usize,
    /// `true` if this packet carried an already-delivered sequence or duplicate fragment.
    pub is_duplicate: bool,
}

/// Combined output of a retransmission poll cycle.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RetransmitBatch {
    /// Retransmission packets ordered strictly by `(channel_id ASC, seq ASC, frag_idx ASC)`.
    pub packets: Vec<WirePacket>,
    /// Any disconnect/degradation events triggered during this poll cycle.
    pub events: Vec<ChannelEvent>,
}

/// Deterministic per-channel traffic, retransmission, buffering, and drop statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelStats {
    pub messages_sent: u64,
    pub packets_sent: u64,
    pub messages_acked: u64,
    pub packets_retransmitted: u64,
    pub messages_delivered: u64,
    pub packets_received: u64,
    pub duplicate_packets: u64,
    pub out_of_order_buffer_peak: usize,
    pub dropped_malformed: u64,
    pub dropped_out_of_window: u64,
    pub retransmit_limit_exceeded: u64,
}

impl ChannelStats {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.messages_sent);
        hasher.write_u64(self.packets_sent);
        hasher.write_u64(self.messages_acked);
        hasher.write_u64(self.packets_retransmitted);
        hasher.write_u64(self.messages_delivered);
        hasher.write_u64(self.packets_received);
        hasher.write_u64(self.duplicate_packets);
        hasher.write_u64(self.out_of_order_buffer_peak as u64);
        hasher.write_u64(self.dropped_malformed);
        hasher.write_u64(self.dropped_out_of_window);
        hasher.write_u64(self.retransmit_limit_exceeded);
    }
}

/// Errors returned by [`ReliableOrderedChannelMux`] configuration and packet operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    ChannelCapacityExceeded {
        channel_id: ChannelId,
        max_channels: usize,
    },
    ChannelDisconnected {
        channel_id: ChannelId,
    },
    PayloadTooLarge {
        payload_bytes: usize,
        max_payload_bytes: usize,
    },
    SendWindowFull {
        channel_id: ChannelId,
        send_window_size: u16,
    },
    MalformedPacket {
        channel_id: ChannelId,
        reason: &'static str,
    },
    SequenceOutOfWindow {
        channel_id: ChannelId,
        seq: MessageSeq,
        ack_base: MessageSeq,
        recv_window_size: u16,
    },
    FragmentConflict {
        channel_id: ChannelId,
        seq: MessageSeq,
        expected_total: u16,
        actual_total: u16,
    },
    PayloadExceedsLimitOnReassembly {
        channel_id: ChannelId,
        seq: MessageSeq,
        reassembled_bytes: usize,
        max_payload_bytes: usize,
    },
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid channel config field `{field}`: {reason}")
            }
            Self::ChannelCapacityExceeded {
                channel_id,
                max_channels,
            } => write!(
                f,
                "cannot open {channel_id}: max_channels={max_channels} reached"
            ),
            Self::ChannelDisconnected { channel_id } => {
                write!(
                    f,
                    "{channel_id} is disconnected after exceeding max_retransmits"
                )
            }
            Self::PayloadTooLarge {
                payload_bytes,
                max_payload_bytes,
            } => write!(
                f,
                "message payload {payload_bytes}B exceeds max_payload_bytes ({max_payload_bytes}B)"
            ),
            Self::SendWindowFull {
                channel_id,
                send_window_size,
            } => write!(
                f,
                "{channel_id} send window is full (limit={send_window_size})"
            ),
            Self::MalformedPacket { channel_id, reason } => {
                write!(f, "malformed wire packet on {channel_id}: {reason}")
            }
            Self::SequenceOutOfWindow {
                channel_id,
                seq,
                ack_base,
                recv_window_size,
            } => write!(
                f,
                "{channel_id} {seq} outside receive window [{ack_base}..+{recv_window_size})"
            ),
            Self::FragmentConflict {
                channel_id,
                seq,
                expected_total,
                actual_total,
            } => write!(
                f,
                "{channel_id} {seq} fragment total mismatch: expected {expected_total}, got {actual_total}"
            ),
            Self::PayloadExceedsLimitOnReassembly {
                channel_id,
                seq,
                reassembled_bytes,
                max_payload_bytes,
            } => write!(
                f,
                "{channel_id} {seq} reassembled payload {reassembled_bytes}B exceeds limit {max_payload_bytes}B"
            ),
        }
    }
}

impl Error for ChannelError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutgoingFragment {
    frag_idx: FragmentIndex,
    payload: Vec<u8>,
    last_sent_tick: u64,
    retransmit_count: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutgoingMessage {
    seq: MessageSeq,
    frag_total: u16,
    acked: bool,
    fragments: Vec<OutgoingFragment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IncomingMessage {
    frag_total: u16,
    total_bytes: usize,
    fragments: BTreeMap<FragmentIndex, Vec<u8>>,
}

impl IncomingMessage {
    #[must_use]
    fn is_complete(&self) -> bool {
        self.fragments.len() == usize::from(self.frag_total)
    }

    #[must_use]
    fn reassemble(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_bytes);
        for payload in self.fragments.into_values() {
            out.extend_from_slice(&payload);
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChannelState {
    health: ChannelHealth,
    send_base: MessageSeq,
    send_next_seq: MessageSeq,
    recv_next_seq: MessageSeq,
    send_window: VecDeque<OutgoingMessage>,
    recv_buffer: BTreeMap<MessageSeq, IncomingMessage>,
    stats: ChannelStats,
}

impl ChannelState {
    #[must_use]
    fn new() -> Self {
        Self {
            health: ChannelHealth::Active,
            send_base: MessageSeq::new(0),
            send_next_seq: MessageSeq::new(0),
            recv_next_seq: MessageSeq::new(0),
            send_window: VecDeque::new(),
            recv_buffer: BTreeMap::new(),
            stats: ChannelStats::default(),
        }
    }

    #[must_use]
    fn compute_sack_bitmap(&self) -> u64 {
        let mut bitmap = 0u64;
        for bit in 0..64u32 {
            let seq = self.recv_next_seq.wrapping_add(1 + bit);
            if let Some(entry) = self.recv_buffer.get(&seq)
                && entry.is_complete()
            {
                bitmap |= 1u64 << bit;
            }
        }
        bitmap
    }

    fn apply_ack_internal(&mut self, ack_base: MessageSeq, sack_bitmap: u64) -> usize {
        if self.send_window.is_empty() {
            return 0;
        }

        // Ignore forged/impossible cumulative ACKs beyond what was actually sent.
        let ack_base_valid = !ack_base.is_after(self.send_next_seq);
        let mut newly_acked = 0usize;

        for msg in &mut self.send_window {
            if msg.acked {
                continue;
            }
            if ack_base_valid && msg.seq.is_before(ack_base) {
                msg.acked = true;
                newly_acked = newly_acked.saturating_add(1);
                continue;
            }
            let dist = msg.seq.signed_distance(ack_base);
            if (1..=64).contains(&dist) {
                let bit = (dist - 1) as u32;
                if (sack_bitmap & (1u64 << bit)) != 0 {
                    msg.acked = true;
                    newly_acked = newly_acked.saturating_add(1);
                }
            }
        }

        while let Some(front) = self.send_window.front() {
            if !front.acked {
                break;
            }
            self.send_window.pop_front();
            self.send_base = self.send_base.wrapping_add(1);
        }

        if newly_acked > 0 {
            self.stats.messages_acked =
                self.stats.messages_acked.saturating_add(newly_acked as u64);
        }
        newly_acked
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.health.discriminant());
        hasher.write_u32(self.send_base.0);
        hasher.write_u32(self.send_next_seq.0);
        hasher.write_u32(self.recv_next_seq.0);
        hasher.write_u64(self.compute_sack_bitmap());

        hasher.write_u64(self.send_window.len() as u64);
        for msg in &self.send_window {
            hasher.write_u32(msg.seq.0);
            hasher.write_u32(u32::from(msg.frag_total));
            hasher.write_u32(u32::from(msg.acked));
            hasher.write_u64(msg.fragments.len() as u64);
            for frag in &msg.fragments {
                hasher.write_u32(u32::from(frag.frag_idx.0));
                hasher.write_u64(frag.last_sent_tick);
                hasher.write_u32(u32::from(frag.retransmit_count));
                hasher.write_u64(frag.payload.len() as u64);
                hasher.write_bytes(&frag.payload);
            }
        }

        hasher.write_u64(self.recv_buffer.len() as u64);
        for (&seq, incoming) in &self.recv_buffer {
            hasher.write_u32(seq.0);
            hasher.write_u32(u32::from(incoming.frag_total));
            hasher.write_u64(incoming.total_bytes as u64);
            hasher.write_u64(incoming.fragments.len() as u64);
            for (&frag_idx, payload) in &incoming.fragments {
                hasher.write_u32(u32::from(frag_idx.0));
                hasher.write_u64(payload.len() as u64);
                hasher.write_bytes(payload);
            }
        }

        self.stats.write_blake3(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChannelMuxRuntimeState {
    channels: BTreeMap<ChannelId, ChannelState>,
    pending_events: Vec<ChannelEvent>,
}

impl ChannelMuxRuntimeState {
    #[must_use]
    fn initial() -> Self {
        Self {
            channels: BTreeMap::new(),
            pending_events: Vec::new(),
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.channels.len() as u64);
        for (&channel_id, state) in &self.channels {
            hasher.write_u32(u32::from(channel_id.0));
            state.write_blake3(hasher);
        }
        hasher.write_u64(self.pending_events.len() as u64);
        for event in &self.pending_events {
            event.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChannelMuxPieSnapshot {
    config: ChannelConfig,
    runtime: ChannelMuxRuntimeState,
}

/// Deterministic, multi-channel reliable-ordered fragmentation multiplexer with
/// 64-bit SACK bitmaps, logical-tick retransmission, and cross-channel HoL isolation.
#[derive(Debug, Clone)]
pub struct ReliableOrderedChannelMux {
    config: ChannelConfig,
    runtime: ChannelMuxRuntimeState,
    pie_snapshot: Option<Box<ChannelMuxPieSnapshot>>,
}

impl ReliableOrderedChannelMux {
    /// Creates a new [`ReliableOrderedChannelMux`] after validating `config`.
    pub fn new(config: ChannelConfig) -> Result<Self, ChannelError> {
        config.validate()?;
        Ok(Self {
            config,
            runtime: ChannelMuxRuntimeState::initial(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable configuration of this multiplexer.
    #[must_use]
    pub const fn config(&self) -> ChannelConfig {
        self.config
    }

    /// Explicitly opens a logical channel (idempotent if already open).
    pub fn open_channel(&mut self, channel_id: ChannelId) -> Result<(), ChannelError> {
        if self.runtime.channels.contains_key(&channel_id) {
            return Ok(());
        }
        if self.runtime.channels.len() >= self.config.max_channels {
            return Err(ChannelError::ChannelCapacityExceeded {
                channel_id,
                max_channels: self.config.max_channels,
            });
        }
        self.runtime
            .channels
            .insert(channel_id, ChannelState::new());
        Ok(())
    }

    /// Closes and removes a logical channel along with all buffered packets.
    pub fn close_channel(&mut self, channel_id: ChannelId) -> bool {
        self.runtime.channels.remove(&channel_id).is_some()
    }

    /// Resets a single logical channel back to clean active state if open.
    pub fn reset_channel(&mut self, channel_id: ChannelId) -> bool {
        if let Some(state) = self.runtime.channels.get_mut(&channel_id) {
            *state = ChannelState::new();
            true
        } else {
            false
        }
    }

    /// Returns the deterministic ordered set of currently open channels.
    #[must_use]
    pub fn open_channels(&self) -> BTreeSet<ChannelId> {
        self.runtime.channels.keys().copied().collect()
    }

    /// Returns the number of currently open channels.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.runtime.channels.len()
    }

    /// Returns the current health of `channel_id`, if open.
    #[must_use]
    pub fn channel_health(&self, channel_id: ChannelId) -> Option<ChannelHealth> {
        self.runtime.channels.get(&channel_id).map(|ch| ch.health)
    }

    /// Returns the current cumulative ACK base and 64-bit SACK bitmap for `channel_id`.
    #[must_use]
    pub fn ack_state(&self, channel_id: ChannelId) -> Option<ChannelAckState> {
        self.runtime
            .channels
            .get(&channel_id)
            .map(|ch| ChannelAckState {
                channel_id,
                ack_base: ch.recv_next_seq,
                sack_bitmap: ch.compute_sack_bitmap(),
            })
    }

    /// Returns per-channel statistics if `channel_id` is open.
    #[must_use]
    pub fn channel_stats(&self, channel_id: ChannelId) -> Option<ChannelStats> {
        self.runtime.channels.get(&channel_id).map(|ch| ch.stats)
    }

    /// Returns aggregated statistics across all open channels.
    #[must_use]
    pub fn aggregate_stats(&self) -> ChannelStats {
        let mut total = ChannelStats::default();
        for ch in self.runtime.channels.values() {
            total.messages_sent = total.messages_sent.saturating_add(ch.stats.messages_sent);
            total.packets_sent = total.packets_sent.saturating_add(ch.stats.packets_sent);
            total.messages_acked = total.messages_acked.saturating_add(ch.stats.messages_acked);
            total.packets_retransmitted = total
                .packets_retransmitted
                .saturating_add(ch.stats.packets_retransmitted);
            total.messages_delivered = total
                .messages_delivered
                .saturating_add(ch.stats.messages_delivered);
            total.packets_received = total
                .packets_received
                .saturating_add(ch.stats.packets_received);
            total.duplicate_packets = total
                .duplicate_packets
                .saturating_add(ch.stats.duplicate_packets);
            total.out_of_order_buffer_peak = total
                .out_of_order_buffer_peak
                .max(ch.stats.out_of_order_buffer_peak);
            total.dropped_malformed = total
                .dropped_malformed
                .saturating_add(ch.stats.dropped_malformed);
            total.dropped_out_of_window = total
                .dropped_out_of_window
                .saturating_add(ch.stats.dropped_out_of_window);
            total.retransmit_limit_exceeded = total
                .retransmit_limit_exceeded
                .saturating_add(ch.stats.retransmit_limit_exceeded);
        }
        total
    }

    /// Returns the number of unacknowledged in-flight messages on `channel_id`.
    #[must_use]
    pub fn in_flight_count(&self, channel_id: ChannelId) -> usize {
        self.runtime
            .channels
            .get(&channel_id)
            .map_or(0, |ch| ch.send_window.len())
    }

    /// Returns the number of currently buffered out-of-order/incomplete messages on `channel_id`.
    #[must_use]
    pub fn buffered_recv_count(&self, channel_id: ChannelId) -> usize {
        self.runtime
            .channels
            .get(&channel_id)
            .map_or(0, |ch| ch.recv_buffer.len())
    }

    /// Returns pending degradation/disconnect events without draining them.
    #[must_use]
    pub fn pending_events(&self) -> &[ChannelEvent] {
        &self.runtime.pending_events
    }

    /// Drains and returns all pending degradation/disconnect events in deterministic order.
    pub fn drain_events(&mut self) -> Vec<ChannelEvent> {
        std::mem::take(&mut self.runtime.pending_events)
    }

    /// Enqueues a reliable ordered message on `channel_id`, splitting it into MTU-bounded
    /// fragments if needed, and returns the initial wire packets to transmit.
    pub fn send_message(
        &mut self,
        channel_id: ChannelId,
        payload: &[u8],
        current_tick: u64,
    ) -> Result<Vec<WirePacket>, ChannelError> {
        if payload.len() > self.config.max_payload_bytes {
            return Err(ChannelError::PayloadTooLarge {
                payload_bytes: payload.len(),
                max_payload_bytes: self.config.max_payload_bytes,
            });
        }

        self.ensure_channel_open(channel_id)?;
        let Some(ch) = self.runtime.channels.get_mut(&channel_id) else {
            return Err(ChannelError::ChannelCapacityExceeded {
                channel_id,
                max_channels: self.config.max_channels,
            });
        };

        if ch.health == ChannelHealth::Disconnected {
            return Err(ChannelError::ChannelDisconnected { channel_id });
        }

        if ch.send_window.len() >= usize::from(self.config.send_window_size) {
            return Err(ChannelError::SendWindowFull {
                channel_id,
                send_window_size: self.config.send_window_size,
            });
        }

        let seq = ch.send_next_seq;
        ch.send_next_seq = ch.send_next_seq.wrapping_add(1);

        let ack_base = ch.recv_next_seq;
        let sack_bitmap = ch.compute_sack_bitmap();

        let mtu = self.config.mtu_fragment_bytes;
        let chunks: Vec<Vec<u8>> = if payload.is_empty() {
            vec![Vec::new()]
        } else {
            payload.chunks(mtu).map(<[u8]>::to_vec).collect()
        };

        let frag_total = chunks.len() as u16;
        let mut outgoing_frags = Vec::with_capacity(chunks.len());
        let mut wire_packets = Vec::with_capacity(chunks.len());

        for (idx, chunk) in chunks.into_iter().enumerate() {
            let frag_idx = FragmentIndex::new(idx as u16);
            wire_packets.push(WirePacket {
                channel_id,
                seq,
                frag_idx,
                frag_total,
                ack_base,
                sack_bitmap,
                payload: chunk.clone(),
            });
            outgoing_frags.push(OutgoingFragment {
                frag_idx,
                payload: chunk,
                last_sent_tick: current_tick,
                retransmit_count: 0,
            });
        }

        ch.send_window.push_back(OutgoingMessage {
            seq,
            frag_total,
            acked: false,
            fragments: outgoing_frags,
        });
        ch.stats.messages_sent = ch.stats.messages_sent.saturating_add(1);
        ch.stats.packets_sent = ch
            .stats
            .packets_sent
            .saturating_add(wire_packets.len() as u64);

        Ok(wire_packets)
    }

    /// Applies an explicit cumulative ACK + 64-bit SACK bitmap to `channel_id`'s send window,
    /// returning the number of newly acknowledged messages.
    pub fn apply_ack(
        &mut self,
        channel_id: ChannelId,
        ack_base: MessageSeq,
        sack_bitmap: u64,
    ) -> Result<usize, ChannelError> {
        let Some(ch) = self.runtime.channels.get_mut(&channel_id) else {
            return Ok(0);
        };
        Ok(ch.apply_ack_internal(ack_base, sack_bitmap))
    }

    /// Ingests an incoming [`WirePacket`], validating all framing and window bounds,
    /// applying piggybacked ACK/SACK feedback, reassembling fragments, and delivering
    /// all contiguous in-order messages for `packet.channel_id`.
    pub fn receive_packet(&mut self, packet: WirePacket) -> Result<ReceiveOutcome, ChannelError> {
        let channel_id = packet.channel_id;
        self.ensure_channel_open(channel_id)?;

        let max_frags = self.config.max_fragments_per_message();
        let mtu = self.config.mtu_fragment_bytes;
        let max_payload = self.config.max_payload_bytes;
        let recv_window_size = self.config.recv_window_size;

        let Some(ch) = self.runtime.channels.get_mut(&channel_id) else {
            return Err(ChannelError::ChannelCapacityExceeded {
                channel_id,
                max_channels: self.config.max_channels,
            });
        };

        // Defensive framing validation before mutating any channel state.
        if packet.frag_total == 0 {
            ch.stats.dropped_malformed = ch.stats.dropped_malformed.saturating_add(1);
            return Err(ChannelError::MalformedPacket {
                channel_id,
                reason: "frag_total must be >= 1",
            });
        }
        if packet.frag_idx.0 >= packet.frag_total {
            ch.stats.dropped_malformed = ch.stats.dropped_malformed.saturating_add(1);
            return Err(ChannelError::MalformedPacket {
                channel_id,
                reason: "frag_idx must be < frag_total",
            });
        }
        if packet.frag_total > max_frags {
            ch.stats.dropped_malformed = ch.stats.dropped_malformed.saturating_add(1);
            return Err(ChannelError::MalformedPacket {
                channel_id,
                reason: "frag_total exceeds configured max_payload_bytes / mtu_fragment_bytes",
            });
        }
        if packet.payload.len() > mtu {
            ch.stats.dropped_malformed = ch.stats.dropped_malformed.saturating_add(1);
            return Err(ChannelError::MalformedPacket {
                channel_id,
                reason: "fragment payload exceeds mtu_fragment_bytes",
            });
        }

        let dist = packet.seq.signed_distance(ch.recv_next_seq);
        let window_i32 = i32::from(recv_window_size);

        if dist < -window_i32 || dist >= window_i32 {
            ch.stats.dropped_out_of_window = ch.stats.dropped_out_of_window.saturating_add(1);
            return Err(ChannelError::SequenceOutOfWindow {
                channel_id,
                seq: packet.seq,
                ack_base: ch.recv_next_seq,
                recv_window_size,
            });
        }

        ch.stats.packets_received = ch.stats.packets_received.saturating_add(1);
        let newly_acked = ch.apply_ack_internal(packet.ack_base, packet.sack_bitmap);

        // Already-delivered recent sequence: treat as duplicate and return current ACK/SACK state.
        if dist < 0 {
            ch.stats.duplicate_packets = ch.stats.duplicate_packets.saturating_add(1);
            return Ok(ReceiveOutcome {
                delivered: Vec::new(),
                ack_base: ch.recv_next_seq,
                sack_bitmap: ch.compute_sack_bitmap(),
                newly_acked,
                is_duplicate: true,
            });
        }

        // Validate against existing reassembly state if present.
        if let Some(existing) = ch.recv_buffer.get(&packet.seq) {
            if existing.frag_total != packet.frag_total {
                ch.stats.dropped_malformed = ch.stats.dropped_malformed.saturating_add(1);
                return Err(ChannelError::FragmentConflict {
                    channel_id,
                    seq: packet.seq,
                    expected_total: existing.frag_total,
                    actual_total: packet.frag_total,
                });
            }
            if existing.fragments.contains_key(&packet.frag_idx) {
                ch.stats.duplicate_packets = ch.stats.duplicate_packets.saturating_add(1);
                return Ok(ReceiveOutcome {
                    delivered: Vec::new(),
                    ack_base: ch.recv_next_seq,
                    sack_bitmap: ch.compute_sack_bitmap(),
                    newly_acked,
                    is_duplicate: true,
                });
            }
            let new_total = existing.total_bytes.saturating_add(packet.payload.len());
            if new_total > max_payload {
                ch.stats.dropped_malformed = ch.stats.dropped_malformed.saturating_add(1);
                return Err(ChannelError::PayloadExceedsLimitOnReassembly {
                    channel_id,
                    seq: packet.seq,
                    reassembled_bytes: new_total,
                    max_payload_bytes: max_payload,
                });
            }
        } else if packet.payload.len() > max_payload {
            ch.stats.dropped_malformed = ch.stats.dropped_malformed.saturating_add(1);
            return Err(ChannelError::PayloadExceedsLimitOnReassembly {
                channel_id,
                seq: packet.seq,
                reassembled_bytes: packet.payload.len(),
                max_payload_bytes: max_payload,
            });
        }

        let entry = ch
            .recv_buffer
            .entry(packet.seq)
            .or_insert_with(|| IncomingMessage {
                frag_total: packet.frag_total,
                total_bytes: 0,
                fragments: BTreeMap::new(),
            });
        entry.total_bytes = entry.total_bytes.saturating_add(packet.payload.len());
        entry.fragments.insert(packet.frag_idx, packet.payload);

        ch.stats.out_of_order_buffer_peak =
            ch.stats.out_of_order_buffer_peak.max(ch.recv_buffer.len());

        let mut delivered = Vec::new();
        while let Some(next_entry) = ch.recv_buffer.get(&ch.recv_next_seq) {
            if !next_entry.is_complete() {
                break;
            }
            if let Some(completed) = ch.recv_buffer.remove(&ch.recv_next_seq) {
                delivered.push(completed.reassemble());
                ch.recv_next_seq = ch.recv_next_seq.wrapping_add(1);
                ch.stats.messages_delivered = ch.stats.messages_delivered.saturating_add(1);
            }
        }

        Ok(ReceiveOutcome {
            delivered,
            ack_base: ch.recv_next_seq,
            sack_bitmap: ch.compute_sack_bitmap(),
            newly_acked,
            is_duplicate: false,
        })
    }

    /// Deterministically polls all open channels at logical `current_tick` and emits
    /// expired retransmission packets ordered strictly by `(channel_id ASC, seq ASC, frag_idx ASC)`.
    ///
    /// Any channel whose fragment exceeds `max_retransmits` transitions to
    /// [`ChannelHealth::Disconnected`], flushes its send queue to avoid unbounded buildup,
    /// and records a [`ChannelEvent::Disconnected`] accessible via [`Self::drain_events`].
    pub fn poll_retransmits(&mut self, current_tick: u64) -> Vec<WirePacket> {
        let mut packets = Vec::new();
        let rto = u64::from(self.config.rto_ticks);
        let max_retransmits = self.config.max_retransmits;

        for (&channel_id, ch) in &mut self.runtime.channels {
            if ch.health != ChannelHealth::Active || ch.send_window.is_empty() {
                continue;
            }

            let ack_base = ch.recv_next_seq;
            let sack_bitmap = ch.compute_sack_bitmap();
            let mut disconnected_event: Option<ChannelEvent> = None;

            'msg_loop: for msg in &mut ch.send_window {
                if msg.acked {
                    continue;
                }
                for frag in &mut msg.fragments {
                    if current_tick.saturating_sub(frag.last_sent_tick) < rto {
                        continue;
                    }
                    if frag.retransmit_count >= max_retransmits {
                        disconnected_event = Some(ChannelEvent::Disconnected {
                            channel_id,
                            seq: msg.seq,
                            frag_idx: frag.frag_idx,
                            retransmits: frag.retransmit_count,
                            tick: current_tick,
                        });
                        break 'msg_loop;
                    }
                    frag.retransmit_count = frag.retransmit_count.saturating_add(1);
                    frag.last_sent_tick = current_tick;
                    ch.stats.packets_retransmitted =
                        ch.stats.packets_retransmitted.saturating_add(1);
                    ch.stats.packets_sent = ch.stats.packets_sent.saturating_add(1);
                    packets.push(WirePacket {
                        channel_id,
                        seq: msg.seq,
                        frag_idx: frag.frag_idx,
                        frag_total: msg.frag_total,
                        ack_base,
                        sack_bitmap,
                        payload: frag.payload.clone(),
                    });
                }
            }

            if let Some(event) = disconnected_event {
                ch.health = ChannelHealth::Disconnected;
                ch.send_window.clear();
                ch.stats.retransmit_limit_exceeded =
                    ch.stats.retransmit_limit_exceeded.saturating_add(1);
                self.runtime.pending_events.push(event);
            }
        }

        packets
    }

    /// Polls expired retransmissions and drains any newly generated degradation events in one call.
    pub fn poll_retransmits_with_events(&mut self, current_tick: u64) -> RetransmitBatch {
        let packets = self.poll_retransmits(current_tick);
        let events = self.drain_events();
        RetransmitBatch { packets, events }
    }

    /// Resets all channels, queues, fragment buffers, sequence numbers, stats, and events.
    pub fn reset(&mut self) {
        self.runtime = ChannelMuxRuntimeState::initial();
    }

    /// Computes a domain-separated BLAKE3 digest of the full multiplexer state
    /// (`"unbound.net.reliable_ordered_channel.v1"`).
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(RELIABLE_ORDERED_CHANNEL_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn ensure_channel_open(&mut self, channel_id: ChannelId) -> Result<(), ChannelError> {
        if self.runtime.channels.contains_key(&channel_id) {
            return Ok(());
        }
        if self.runtime.channels.len() >= self.config.max_channels {
            return Err(ChannelError::ChannelCapacityExceeded {
                channel_id,
                max_channels: self.config.max_channels,
            });
        }
        self.runtime
            .channels
            .insert(channel_id, ChannelState::new());
        Ok(())
    }
}

impl PieParticipant for ReliableOrderedChannelMux {
    fn participant_name(&self) -> &'static str {
        "net_reliable_ordered_channel_mux"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(ChannelMuxPieSnapshot {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_mtu_and_zero_channels_config() {
        let zero_mtu = ChannelConfig {
            mtu_fragment_bytes: 0,
            ..ChannelConfig::default()
        };
        assert!(matches!(
            ReliableOrderedChannelMux::new(zero_mtu),
            Err(ChannelError::InvalidConfig {
                field: "mtu_fragment_bytes",
                ..
            })
        ));

        let zero_channels = ChannelConfig {
            max_channels: 0,
            ..ChannelConfig::default()
        };
        assert!(matches!(
            ReliableOrderedChannelMux::new(zero_channels),
            Err(ChannelError::InvalidConfig {
                field: "max_channels",
                ..
            })
        ));
    }

    #[test]
    fn sequence_wrapping_serial_arithmetic() {
        let high = MessageSeq::new(u32::MAX);
        let zero = MessageSeq::new(0);
        let one = MessageSeq::new(1);

        assert!(zero.is_after(high));
        assert!(high.is_before(zero));
        assert_eq!(zero.signed_distance(high), 1);
        assert_eq!(one.signed_distance(high), 2);
        assert_eq!(high.signed_distance(zero), -1);
    }

    #[test]
    fn empty_payload_produces_single_valid_fragment() {
        let mut sender = ReliableOrderedChannelMux::new(ChannelConfig::default()).unwrap();
        let mut receiver = ReliableOrderedChannelMux::new(ChannelConfig::default()).unwrap();
        let ch = ChannelId::new(0);

        let packets = sender.send_message(ch, b"", 0).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].frag_idx, FragmentIndex::new(0));
        assert_eq!(packets[0].frag_total, 1);

        let outcome = receiver.receive_packet(packets[0].clone()).unwrap();
        assert_eq!(outcome.delivered, vec![Vec::<u8>::new()]);
        assert_eq!(outcome.ack_base, MessageSeq::new(1));
    }
}
