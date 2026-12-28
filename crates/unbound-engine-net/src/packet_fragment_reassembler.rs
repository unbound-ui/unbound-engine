use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const PACKET_FRAGMENT_REASSEMBLER_HASH_DOMAIN: &[u8] =
    b"unbound.net.packet_fragment_reassembler.v1";

pub const MAX_ALLOWED_FRAGMENTS_PER_MESSAGE: u16 = 64;

pub const DEFAULT_MAX_FRAGMENT_PAYLOAD_BYTES: u16 = 1_200;

pub const DEFAULT_MAX_FRAGMENTS_PER_MESSAGE: u16 = 64;

pub const DEFAULT_MAX_INFLIGHT_MESSAGES_PER_PEER: usize = 32;

pub const DEFAULT_MAX_TOTAL_BUFFERED_BYTES: usize = 4 * 1024 * 1024;

pub const DEFAULT_REASSEMBLY_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentError {
    ZeroFragmentPayloadBytes,
    ZeroMaxFragmentsPerMessage,
    MaxFragmentsExceedsHardLimit {
        requested: u16,
        limit: u16,
    },
    ZeroInflightPerPeer,
    ZeroTotalBufferedBytes,
    ZeroReassemblyTimeoutMs,
    PayloadTooLarge {
        payload_len: usize,
        max_message_bytes: usize,
    },
}

impl fmt::Display for FragmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroFragmentPayloadBytes => {
                write!(f, "max_fragment_payload_bytes must be greater than 0")
            }
            Self::ZeroMaxFragmentsPerMessage => {
                write!(f, "max_fragments_per_message must be greater than 0")
            }
            Self::MaxFragmentsExceedsHardLimit { requested, limit } => write!(
                f,
                "max_fragments_per_message ({requested}) exceeds hard limit ({limit})"
            ),
            Self::ZeroInflightPerPeer => {
                write!(f, "max_inflight_messages_per_peer must be greater than 0")
            }
            Self::ZeroTotalBufferedBytes => {
                write!(f, "max_total_buffered_bytes must be greater than 0")
            }
            Self::ZeroReassemblyTimeoutMs => {
                write!(f, "reassembly_timeout_ms must be greater than 0")
            }
            Self::PayloadTooLarge {
                payload_len,
                max_message_bytes,
            } => write!(
                f,
                "payload length ({payload_len}) exceeds maximum reassemblable size ({max_message_bytes})"
            ),
        }
    }
}

impl Error for FragmentError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentConfig {
    pub max_fragment_payload_bytes: u16,
    pub max_fragments_per_message: u16,
    pub max_inflight_messages_per_peer: usize,
    pub max_total_buffered_bytes: usize,
    pub reassembly_timeout_ms: u64,
}

impl Default for FragmentConfig {
    fn default() -> Self {
        Self {
            max_fragment_payload_bytes: DEFAULT_MAX_FRAGMENT_PAYLOAD_BYTES,
            max_fragments_per_message: DEFAULT_MAX_FRAGMENTS_PER_MESSAGE,
            max_inflight_messages_per_peer: DEFAULT_MAX_INFLIGHT_MESSAGES_PER_PEER,
            max_total_buffered_bytes: DEFAULT_MAX_TOTAL_BUFFERED_BYTES,
            reassembly_timeout_ms: DEFAULT_REASSEMBLY_TIMEOUT_MS,
        }
    }
}

impl FragmentConfig {
    pub const fn validate(&self) -> Result<(), FragmentError> {
        if self.max_fragment_payload_bytes == 0 {
            return Err(FragmentError::ZeroFragmentPayloadBytes);
        }
        if self.max_fragments_per_message == 0 {
            return Err(FragmentError::ZeroMaxFragmentsPerMessage);
        }
        if self.max_fragments_per_message > MAX_ALLOWED_FRAGMENTS_PER_MESSAGE {
            return Err(FragmentError::MaxFragmentsExceedsHardLimit {
                requested: self.max_fragments_per_message,
                limit: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE,
            });
        }
        if self.max_inflight_messages_per_peer == 0 {
            return Err(FragmentError::ZeroInflightPerPeer);
        }
        if self.max_total_buffered_bytes == 0 {
            return Err(FragmentError::ZeroTotalBufferedBytes);
        }
        if self.reassembly_timeout_ms == 0 {
            return Err(FragmentError::ZeroReassemblyTimeoutMs);
        }
        Ok(())
    }

    #[must_use]
    pub const fn max_message_payload_bytes(&self) -> usize {
        let clamped_fragments =
            if self.max_fragments_per_message > MAX_ALLOWED_FRAGMENTS_PER_MESSAGE {
                MAX_ALLOWED_FRAGMENTS_PER_MESSAGE
            } else {
                self.max_fragments_per_message
            };
        (self.max_fragment_payload_bytes as usize).saturating_mul(clamped_fragments as usize)
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(u32::from(self.max_fragment_payload_bytes));
        hasher.write_u32(u32::from(self.max_fragments_per_message));
        hasher.write_u64(self.max_inflight_messages_per_peer as u64);
        hasher.write_u64(self.max_total_buffered_bytes as u64);
        hasher.write_u64(self.reassembly_timeout_ms);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FragmentHeader {
    pub peer_id: u64,
    pub message_id: u32,
    pub fragment_index: u16,
    pub fragment_count: u16,
    pub payload_len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentPacket {
    pub header: FragmentHeader,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentRejectReason {
    InvalidConfig,
    ZeroFragmentCount,
    FragmentCountExceedsLimit {
        fragment_count: u16,
        max_fragments: u16,
    },
    FragmentIndexOutOfRange {
        fragment_index: u16,
        fragment_count: u16,
    },
    PayloadLengthMismatch {
        declared_len: u16,
        actual_len: usize,
    },
    FragmentPayloadTooLarge {
        payload_len: usize,
        max_fragment_payload_bytes: u16,
    },
    FragmentCountConflict {
        expected: u16,
        received: u16,
    },
    PeerInflightLimitExceeded {
        peer_id: u64,
        limit: usize,
    },
    GlobalBufferLimitExceeded {
        required_bytes: usize,
        limit_bytes: usize,
    },
}

impl fmt::Display for FragmentRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "reassembler configuration has zero fragment bounds"),
            Self::ZeroFragmentCount => write!(f, "fragment_count must be greater than 0"),
            Self::FragmentCountExceedsLimit {
                fragment_count,
                max_fragments,
            } => write!(
                f,
                "fragment_count ({fragment_count}) exceeds limit ({max_fragments})"
            ),
            Self::FragmentIndexOutOfRange {
                fragment_index,
                fragment_count,
            } => write!(
                f,
                "fragment_index ({fragment_index}) out of range for fragment_count ({fragment_count})"
            ),
            Self::PayloadLengthMismatch {
                declared_len,
                actual_len,
            } => write!(
                f,
                "declared payload_len ({declared_len}) does not match actual length ({actual_len})"
            ),
            Self::FragmentPayloadTooLarge {
                payload_len,
                max_fragment_payload_bytes,
            } => write!(
                f,
                "fragment payload length ({payload_len}) exceeds max_fragment_payload_bytes ({max_fragment_payload_bytes})"
            ),
            Self::FragmentCountConflict { expected, received } => write!(
                f,
                "fragment_count conflict for inflight message: expected {expected}, received {received}"
            ),
            Self::PeerInflightLimitExceeded { peer_id, limit } => write!(
                f,
                "peer {peer_id} exceeded max_inflight_messages_per_peer ({limit})"
            ),
            Self::GlobalBufferLimitExceeded {
                required_bytes,
                limit_bytes,
            } => write!(
                f,
                "global buffered bytes ({required_bytes}) would exceed max_total_buffered_bytes ({limit_bytes})"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyEvent {
    Incomplete,
    DuplicateIgnored,
    Completed {
        peer_id: u64,
        message_id: u32,
        payload: Vec<u8>,
    },
    Rejected(FragmentRejectReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReassemblerTelemetry {
    pub completed_messages: u64,
    pub expired_messages: u64,
    pub duplicate_fragments: u64,
    pub rejected_quota: u64,
    pub rejected_malformed: u64,
    pub current_buffered_bytes: usize,
}

impl ReassemblerTelemetry {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.completed_messages);
        hasher.write_u64(self.expired_messages);
        hasher.write_u64(self.duplicate_fragments);
        hasher.write_u64(self.rejected_quota);
        hasher.write_u64(self.rejected_malformed);
        hasher.write_u64(self.current_buffered_bytes as u64);
    }
}

pub fn fragment_message(
    peer_id: u64,
    message_id: u32,
    payload: &[u8],
    config: FragmentConfig,
) -> Result<Vec<FragmentPacket>, FragmentError> {
    config.validate()?;

    let chunk_size = usize::from(config.max_fragment_payload_bytes);
    let max_message_bytes = config.max_message_payload_bytes();
    if payload.len() > max_message_bytes {
        return Err(FragmentError::PayloadTooLarge {
            payload_len: payload.len(),
            max_message_bytes,
        });
    }

    if payload.is_empty() {
        return Ok(vec![FragmentPacket {
            header: FragmentHeader {
                peer_id,
                message_id,
                fragment_index: 0,
                fragment_count: 1,
                payload_len: 0,
            },
            payload: Vec::new(),
        }]);
    }

    let total_chunks = payload.len().div_ceil(chunk_size);
    let fragment_count =
        u16::try_from(total_chunks).map_err(|_| FragmentError::PayloadTooLarge {
            payload_len: payload.len(),
            max_message_bytes,
        })?;

    let mut packets = Vec::with_capacity(total_chunks);
    for (idx, chunk) in payload.chunks(chunk_size).enumerate() {
        let fragment_index = u16::try_from(idx).map_err(|_| FragmentError::PayloadTooLarge {
            payload_len: payload.len(),
            max_message_bytes,
        })?;
        let payload_len =
            u16::try_from(chunk.len()).map_err(|_| FragmentError::PayloadTooLarge {
                payload_len: payload.len(),
                max_message_bytes,
            })?;
        packets.push(FragmentPacket {
            header: FragmentHeader {
                peer_id,
                message_id,
                fragment_index,
                fragment_count,
                payload_len,
            },
            payload: chunk.to_vec(),
        });
    }
    Ok(packets)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InflightSlot {
    created_ms: u64,
    fragment_count: u16,
    buffered_bytes: usize,
    fragments: BTreeMap<u16, Vec<u8>>,
}

impl InflightSlot {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.created_ms);
        hasher.write_u32(u32::from(self.fragment_count));
        hasher.write_u64(self.buffered_bytes as u64);
        hasher.write_u64(self.fragments.len() as u64);
        for (&fragment_index, data) in &self.fragments {
            hasher.write_u32(u32::from(fragment_index));
            hasher.write_u64(data.len() as u64);
            hasher.write_bytes(data);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ReassemblerRuntimeState {
    inflight: BTreeMap<(u64, u32), InflightSlot>,
    peer_inflight_counts: BTreeMap<u64, usize>,
    telemetry: ReassemblerTelemetry,
}

impl ReassemblerRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.inflight.len() as u64);
        for (&(peer_id, message_id), slot) in &self.inflight {
            hasher.write_u64(peer_id);
            hasher.write_u32(message_id);
            slot.write_blake3(hasher);
        }

        hasher.write_u64(self.peer_inflight_counts.len() as u64);
        for (&peer_id, &count) in &self.peer_inflight_counts {
            hasher.write_u64(peer_id);
            hasher.write_u64(count as u64);
        }

        self.telemetry.write_blake3(hasher);
    }

    fn decrement_peer_inflight(&mut self, peer_id: u64) {
        if let Some(count) = self.peer_inflight_counts.get_mut(&peer_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.peer_inflight_counts.remove(&peer_id);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct PacketFragmentReassemblerPieSnapshot {
    config: FragmentConfig,
    runtime: ReassemblerRuntimeState,
}

#[derive(Debug, Clone)]
pub struct PacketFragmentReassembler {
    config: FragmentConfig,
    runtime: ReassemblerRuntimeState,
    pie_snapshot: Option<Box<PacketFragmentReassemblerPieSnapshot>>,
}

impl Default for PacketFragmentReassembler {
    fn default() -> Self {
        Self::new(FragmentConfig::default())
    }
}

impl PacketFragmentReassembler {
    #[must_use]
    pub fn new(config: FragmentConfig) -> Self {
        Self {
            config,
            runtime: ReassemblerRuntimeState::default(),
            pie_snapshot: None,
        }
    }

    pub fn try_new(config: FragmentConfig) -> Result<Self, FragmentError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    #[must_use]
    pub const fn config(&self) -> FragmentConfig {
        self.config
    }

    #[must_use]
    pub const fn telemetry(&self) -> ReassemblerTelemetry {
        self.runtime.telemetry
    }

    #[must_use]
    pub fn inflight_message_count(&self) -> usize {
        self.runtime.inflight.len()
    }

    #[must_use]
    pub fn peer_inflight_message_count(&self, peer_id: u64) -> usize {
        self.runtime
            .peer_inflight_counts
            .get(&peer_id)
            .copied()
            .unwrap_or(0)
    }

    #[must_use]
    pub const fn current_buffered_bytes(&self) -> usize {
        self.runtime.telemetry.current_buffered_bytes
    }

    pub fn ingest(&mut self, packet: FragmentPacket, now_ms: u64) -> ReassemblyEvent {
        let effective_max_fragments = self
            .config
            .max_fragments_per_message
            .min(MAX_ALLOWED_FRAGMENTS_PER_MESSAGE);
        if self.config.max_fragment_payload_bytes == 0 || effective_max_fragments == 0 {
            return self.reject_malformed(FragmentRejectReason::InvalidConfig);
        }

        let header = packet.header;
        if header.fragment_count == 0 {
            return self.reject_malformed(FragmentRejectReason::ZeroFragmentCount);
        }
        if header.fragment_count > effective_max_fragments {
            return self.reject_malformed(FragmentRejectReason::FragmentCountExceedsLimit {
                fragment_count: header.fragment_count,
                max_fragments: effective_max_fragments,
            });
        }
        if header.fragment_index >= header.fragment_count {
            return self.reject_malformed(FragmentRejectReason::FragmentIndexOutOfRange {
                fragment_index: header.fragment_index,
                fragment_count: header.fragment_count,
            });
        }
        let actual_len = packet.payload.len();
        if actual_len != usize::from(header.payload_len) {
            return self.reject_malformed(FragmentRejectReason::PayloadLengthMismatch {
                declared_len: header.payload_len,
                actual_len,
            });
        }
        if actual_len > usize::from(self.config.max_fragment_payload_bytes) {
            return self.reject_malformed(FragmentRejectReason::FragmentPayloadTooLarge {
                payload_len: actual_len,
                max_fragment_payload_bytes: self.config.max_fragment_payload_bytes,
            });
        }

        let key = (header.peer_id, header.message_id);
        if let Some(existing_slot) = self.runtime.inflight.get(&key) {
            if existing_slot.fragment_count != header.fragment_count {
                return self.reject_malformed(FragmentRejectReason::FragmentCountConflict {
                    expected: existing_slot.fragment_count,
                    received: header.fragment_count,
                });
            }
            if existing_slot.fragments.contains_key(&header.fragment_index) {
                self.runtime.telemetry.duplicate_fragments =
                    self.runtime.telemetry.duplicate_fragments.saturating_add(1);
                return ReassemblyEvent::DuplicateIgnored;
            }
            let required_bytes = self
                .runtime
                .telemetry
                .current_buffered_bytes
                .saturating_add(actual_len);
            if required_bytes > self.config.max_total_buffered_bytes {
                return self.reject_quota(FragmentRejectReason::GlobalBufferLimitExceeded {
                    required_bytes,
                    limit_bytes: self.config.max_total_buffered_bytes,
                });
            }

            let is_complete = if let Some(slot) = self.runtime.inflight.get_mut(&key) {
                slot.fragments.insert(header.fragment_index, packet.payload);
                slot.buffered_bytes = slot.buffered_bytes.saturating_add(actual_len);
                self.runtime.telemetry.current_buffered_bytes = self
                    .runtime
                    .telemetry
                    .current_buffered_bytes
                    .saturating_add(actual_len);
                slot.fragments.len() == usize::from(slot.fragment_count)
            } else {
                false
            };

            if is_complete && let Some(completed_slot) = self.runtime.inflight.remove(&key) {
                self.runtime.decrement_peer_inflight(header.peer_id);
                self.runtime.telemetry.current_buffered_bytes = self
                    .runtime
                    .telemetry
                    .current_buffered_bytes
                    .saturating_sub(completed_slot.buffered_bytes);
                self.runtime.telemetry.completed_messages =
                    self.runtime.telemetry.completed_messages.saturating_add(1);

                let mut assembled = Vec::with_capacity(completed_slot.buffered_bytes);
                for chunk in completed_slot.fragments.into_values() {
                    assembled.extend_from_slice(&chunk);
                }
                return ReassemblyEvent::Completed {
                    peer_id: header.peer_id,
                    message_id: header.message_id,
                    payload: assembled,
                };
            }

            return ReassemblyEvent::Incomplete;
        }

        let current_peer_inflight = self.peer_inflight_message_count(header.peer_id);
        if current_peer_inflight >= self.config.max_inflight_messages_per_peer {
            return self.reject_quota(FragmentRejectReason::PeerInflightLimitExceeded {
                peer_id: header.peer_id,
                limit: self.config.max_inflight_messages_per_peer,
            });
        }

        let required_bytes = self
            .runtime
            .telemetry
            .current_buffered_bytes
            .saturating_add(actual_len);
        if required_bytes > self.config.max_total_buffered_bytes {
            return self.reject_quota(FragmentRejectReason::GlobalBufferLimitExceeded {
                required_bytes,
                limit_bytes: self.config.max_total_buffered_bytes,
            });
        }

        if header.fragment_count == 1 {
            self.runtime.telemetry.completed_messages =
                self.runtime.telemetry.completed_messages.saturating_add(1);
            return ReassemblyEvent::Completed {
                peer_id: header.peer_id,
                message_id: header.message_id,
                payload: packet.payload,
            };
        }

        let mut fragments = BTreeMap::new();
        fragments.insert(header.fragment_index, packet.payload);
        self.runtime.inflight.insert(
            key,
            InflightSlot {
                created_ms: now_ms,
                fragment_count: header.fragment_count,
                buffered_bytes: actual_len,
                fragments,
            },
        );
        let peer_count = self
            .runtime
            .peer_inflight_counts
            .entry(header.peer_id)
            .or_insert(0);
        *peer_count = peer_count.saturating_add(1);
        self.runtime.telemetry.current_buffered_bytes = self
            .runtime
            .telemetry
            .current_buffered_bytes
            .saturating_add(actual_len);

        ReassemblyEvent::Incomplete
    }

    pub fn tick(&mut self, now_ms: u64) -> usize {
        let timeout_ms = self.config.reassembly_timeout_ms;
        let expired_keys: Vec<(u64, u32)> = self
            .runtime
            .inflight
            .iter()
            .filter_map(|(&key, slot)| {
                if now_ms.saturating_sub(slot.created_ms) >= timeout_ms {
                    Some(key)
                } else {
                    None
                }
            })
            .collect();

        let evicted = expired_keys.len();
        for key in expired_keys {
            if let Some(slot) = self.runtime.inflight.remove(&key) {
                self.runtime.decrement_peer_inflight(key.0);
                self.runtime.telemetry.current_buffered_bytes = self
                    .runtime
                    .telemetry
                    .current_buffered_bytes
                    .saturating_sub(slot.buffered_bytes);
                self.runtime.telemetry.expired_messages =
                    self.runtime.telemetry.expired_messages.saturating_add(1);
            }
        }
        evicted
    }

    pub fn clear_peer(&mut self, peer_id: u64) -> usize {
        let keys: Vec<(u64, u32)> = self
            .runtime
            .inflight
            .keys()
            .copied()
            .filter(|&(p, _)| p == peer_id)
            .collect();
        let evicted = keys.len();
        for key in keys {
            if let Some(slot) = self.runtime.inflight.remove(&key) {
                self.runtime.decrement_peer_inflight(peer_id);
                self.runtime.telemetry.current_buffered_bytes = self
                    .runtime
                    .telemetry
                    .current_buffered_bytes
                    .saturating_sub(slot.buffered_bytes);
            }
        }
        evicted
    }

    pub fn reset_for_pie(&mut self) {
        self.runtime = ReassemblerRuntimeState::default();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(PACKET_FRAGMENT_REASSEMBLER_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn reject_malformed(&mut self, reason: FragmentRejectReason) -> ReassemblyEvent {
        self.runtime.telemetry.rejected_malformed =
            self.runtime.telemetry.rejected_malformed.saturating_add(1);
        ReassemblyEvent::Rejected(reason)
    }

    fn reject_quota(&mut self, reason: FragmentRejectReason) -> ReassemblyEvent {
        self.runtime.telemetry.rejected_quota =
            self.runtime.telemetry.rejected_quota.saturating_add(1);
        ReassemblyEvent::Rejected(reason)
    }
}

impl PieParticipant for PacketFragmentReassembler {
    fn participant_name(&self) -> &'static str {
        "net_packet_fragment_reassembler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(PacketFragmentReassemblerPieSnapshot {
            config: self.config,
            runtime: self.runtime.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.runtime = snapshot.runtime;
        } else {
            self.reset_for_pie();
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
    fn config_validation_enforces_all_bounds() {
        let valid = FragmentConfig::default();
        assert_eq!(valid.validate(), Ok(()));

        assert_eq!(
            FragmentConfig {
                max_fragment_payload_bytes: 0,
                ..valid
            }
            .validate(),
            Err(FragmentError::ZeroFragmentPayloadBytes)
        );
        assert_eq!(
            FragmentConfig {
                max_fragments_per_message: 0,
                ..valid
            }
            .validate(),
            Err(FragmentError::ZeroMaxFragmentsPerMessage)
        );
        assert_eq!(
            FragmentConfig {
                max_fragments_per_message: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE + 1,
                ..valid
            }
            .validate(),
            Err(FragmentError::MaxFragmentsExceedsHardLimit {
                requested: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE + 1,
                limit: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE,
            })
        );
        assert_eq!(
            FragmentConfig {
                max_inflight_messages_per_peer: 0,
                ..valid
            }
            .validate(),
            Err(FragmentError::ZeroInflightPerPeer)
        );
        assert_eq!(
            FragmentConfig {
                max_total_buffered_bytes: 0,
                ..valid
            }
            .validate(),
            Err(FragmentError::ZeroTotalBufferedBytes)
        );
        assert_eq!(
            FragmentConfig {
                reassembly_timeout_ms: 0,
                ..valid
            }
            .validate(),
            Err(FragmentError::ZeroReassemblyTimeoutMs)
        );
    }

    #[test]
    fn fragment_message_splits_and_rejects_oversized_payloads() {
        let config = FragmentConfig {
            max_fragment_payload_bytes: 4,
            max_fragments_per_message: 3,
            max_inflight_messages_per_peer: 4,
            max_total_buffered_bytes: 64,
            reassembly_timeout_ms: 1_000,
        };

        let empty = fragment_message(1, 10, &[], config);
        assert_eq!(
            empty,
            Ok(vec![FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 10,
                    fragment_index: 0,
                    fragment_count: 1,
                    payload_len: 0,
                },
                payload: Vec::new(),
            }])
        );

        let payload: Vec<u8> = (0u8..10u8).collect();
        let frags = match fragment_message(7, 42, &payload, config) {
            Ok(packets) => packets,
            Err(err) => panic!("expected valid fragmentation, got {err}"),
        };
        assert_eq!(frags.len(), 3);
        assert_eq!(frags[0].header.fragment_index, 0);
        assert_eq!(frags[0].header.fragment_count, 3);
        assert_eq!(frags[0].payload, vec![0, 1, 2, 3]);
        assert_eq!(frags[1].payload, vec![4, 5, 6, 7]);
        assert_eq!(frags[2].header.payload_len, 2);
        assert_eq!(frags[2].payload, vec![8, 9]);

        let oversized = vec![0u8; 13];
        assert_eq!(
            fragment_message(7, 43, &oversized, config),
            Err(FragmentError::PayloadTooLarge {
                payload_len: 13,
                max_message_bytes: 12,
            })
        );
    }
}
