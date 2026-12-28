use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const CLIENT_INPUT_REDUNDANCY_ENCODER_HASH_DOMAIN: &[u8] =
    b"unbound.net.client_input_redundancy_encoder.v1";
pub const CLIENT_INPUT_REDUNDANCY_DECODER_HASH_DOMAIN: &[u8] =
    b"unbound.net.client_input_redundancy_decoder.v1";

pub const DEFAULT_REDUNDANCY_WINDOW_FRAMES: usize = 64;
pub const MAX_ALLOWED_REDUNDANCY_WINDOW_FRAMES: usize = 64;
pub const DEFAULT_REDUNDANCY_PER_PACKET: usize = 16;
pub const MAX_ALLOWED_REDUNDANCY_PER_PACKET: usize = 64;
pub const DEFAULT_REDUNDANCY_MAX_PAYLOAD_BYTES: usize = 256;
pub const MAX_ALLOWED_REDUNDANCY_PAYLOAD_BYTES: usize = u16::MAX as usize;
pub const DEFAULT_REDUNDANCY_MAX_PACKET_BYTES: usize = 1_200;
pub const MAX_ALLOWED_REDUNDANCY_PACKET_BYTES: usize = u16::MAX as usize;

const PACKET_MAGIC: [u8; 4] = *b"UIRC";
const PACKET_VERSION: u8 = 1;
const PACKET_RESERVED: u8 = 0;
const PACKET_HEADER_BYTES: usize = 8;
const FRAME_HEADER_BYTES: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedundancyConfig {
    pub max_window_frames: usize,
    pub max_redundancy_per_packet: usize,
    pub max_payload_bytes: usize,
    pub max_packet_bytes: usize,
}

impl Default for RedundancyConfig {
    fn default() -> Self {
        Self {
            max_window_frames: DEFAULT_REDUNDANCY_WINDOW_FRAMES,
            max_redundancy_per_packet: DEFAULT_REDUNDANCY_PER_PACKET,
            max_payload_bytes: DEFAULT_REDUNDANCY_MAX_PAYLOAD_BYTES,
            max_packet_bytes: DEFAULT_REDUNDANCY_MAX_PACKET_BYTES,
        }
    }
}

impl RedundancyConfig {
    #[must_use]
    const fn effective_window_frames(self) -> usize {
        if self.max_window_frames == 0 {
            1
        } else if self.max_window_frames > MAX_ALLOWED_REDUNDANCY_WINDOW_FRAMES {
            MAX_ALLOWED_REDUNDANCY_WINDOW_FRAMES
        } else {
            self.max_window_frames
        }
    }

    #[must_use]
    const fn window_mask(self) -> u64 {
        let window = self.effective_window_frames();
        if window >= 64 {
            u64::MAX
        } else {
            (1_u64 << window) - 1
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.max_window_frames as u64);
        hasher.write_u64(self.max_redundancy_per_packet as u64);
        hasher.write_u64(self.max_payload_bytes as u64);
        hasher.write_u64(self.max_packet_bytes as u64);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInputFrame {
    pub tick: u32,
    pub buttons_mask: u32,
    pub move_x_q15: i16,
    pub move_y_q15: i16,
    pub payload: Vec<u8>,
}

impl ClientInputFrame {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.tick);
        hasher.write_u32(self.buttons_mask);
        hasher.write_bytes(&self.move_x_q15.to_le_bytes());
        hasher.write_bytes(&self.move_y_q15.to_le_bytes());
        hasher.write_u64(self.payload.len() as u64);
        hasher.write_bytes(&self.payload);
    }

    #[must_use]
    fn encoded_size(&self) -> Option<usize> {
        FRAME_HEADER_BYTES.checked_add(self.payload.len())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AckFeedback {
    pub highest_ack_tick: u32,
    pub ack_bitmap: u64,
}

impl AckFeedback {
    #[must_use]
    pub const fn is_acked(self, tick: u32) -> bool {
        if self.ack_bitmap == 0 || tick > self.highest_ack_tick {
            return false;
        }
        let delta = self.highest_ack_tick - tick;
        if delta >= 64 {
            return false;
        }
        (self.ack_bitmap & (1_u64 << delta)) != 0
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.highest_ack_tick);
        hasher.write_u64(self.ack_bitmap);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodePacketOutcome {
    pub recovered_frames: Vec<ClientInputFrame>,
    pub duplicate_count: u32,
    pub dropped_too_old: u32,
    pub ack_feedback: AckFeedback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedundancyCodecError {
    PayloadTooLarge,
    PacketTruncated,
    InvalidFrameCount,
    PacketTooLarge,
    TickOverflow,
}

impl fmt::Display for RedundancyCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "input frame payload exceeds configured limit"),
            Self::PacketTruncated => write!(f, "redundant input packet is truncated or malformed"),
            Self::InvalidFrameCount => write!(f, "redundant input packet frame count is invalid"),
            Self::PacketTooLarge => write!(f, "redundant input packet exceeds max_packet_bytes"),
            Self::TickOverflow => write!(f, "input frame tick overflows supported u32 range"),
        }
    }
}

impl Error for RedundancyCodecError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EncoderRuntimeState {
    pending_frames: BTreeMap<u32, ClientInputFrame>,
    highest_pushed_tick: Option<u32>,
    last_ack: AckFeedback,
}

impl EncoderRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self.highest_pushed_tick {
            None => hasher.write_u32(0),
            Some(tick) => {
                hasher.write_u32(1);
                hasher.write_u32(tick);
            }
        }
        self.last_ack.write_blake3(hasher);
        hasher.write_u64(self.pending_frames.len() as u64);
        for frame in self.pending_frames.values() {
            frame.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone)]
struct EncoderPieSnapshot {
    config: RedundancyConfig,
    runtime: EncoderRuntimeState,
}

#[derive(Debug, Clone)]
pub struct ClientInputRedundancyEncoder {
    config: RedundancyConfig,
    runtime: EncoderRuntimeState,
    pie_snapshot: Option<Box<EncoderPieSnapshot>>,
}

impl ClientInputRedundancyEncoder {
    #[must_use]
    pub fn new(config: RedundancyConfig) -> Self {
        Self {
            config,
            runtime: EncoderRuntimeState::default(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> RedundancyConfig {
        self.config
    }

    #[must_use]
    pub fn pending_frame_count(&self) -> usize {
        self.runtime.pending_frames.len()
    }

    #[must_use]
    pub fn has_pending_tick(&self, tick: u32) -> bool {
        self.runtime.pending_frames.contains_key(&tick)
    }

    #[must_use]
    pub fn pending_ticks(&self) -> Vec<u32> {
        self.runtime.pending_frames.keys().copied().collect()
    }

    #[must_use]
    pub const fn highest_pushed_tick(&self) -> Option<u32> {
        self.runtime.highest_pushed_tick
    }

    #[must_use]
    pub const fn last_ack(&self) -> AckFeedback {
        self.runtime.last_ack
    }

    pub fn push_frame(&mut self, frame: ClientInputFrame) -> Result<(), RedundancyCodecError> {
        if frame.tick.checked_add(1).is_none() {
            return Err(RedundancyCodecError::TickOverflow);
        }
        if frame.payload.len() > self.config.max_payload_bytes
            || frame.payload.len() > MAX_ALLOWED_REDUNDANCY_PAYLOAD_BYTES
        {
            return Err(RedundancyCodecError::PayloadTooLarge);
        }
        let single_packet_size = frame
            .encoded_size()
            .and_then(|size| PACKET_HEADER_BYTES.checked_add(size))
            .ok_or(RedundancyCodecError::PacketTooLarge)?;
        if single_packet_size > self.config.max_packet_bytes {
            return Err(RedundancyCodecError::PacketTooLarge);
        }

        let tick = frame.tick;
        let window = self.config.effective_window_frames();
        let next_highest = match self.runtime.highest_pushed_tick {
            Some(prev) => prev.max(tick),
            None => tick,
        };
        let min_valid_tick = next_highest.saturating_sub((window - 1) as u32);
        if tick < min_valid_tick {
            return Ok(());
        }

        self.runtime.highest_pushed_tick = Some(next_highest);
        self.runtime.pending_frames.insert(tick, frame);

        while let Some((&oldest_tick, _)) = self.runtime.pending_frames.first_key_value() {
            if oldest_tick < min_valid_tick || self.runtime.pending_frames.len() > window {
                self.runtime.pending_frames.pop_first();
            } else {
                break;
            }
        }

        Ok(())
    }

    pub fn apply_ack(&mut self, ack: AckFeedback) -> usize {
        if ack.ack_bitmap == 0 {
            return 0;
        }

        if self.runtime.last_ack.ack_bitmap == 0 {
            self.runtime.last_ack = ack;
        } else if ack.highest_ack_tick > self.runtime.last_ack.highest_ack_tick {
            let shift = ack.highest_ack_tick - self.runtime.last_ack.highest_ack_tick;
            let shifted_prev = if shift >= 64 {
                0
            } else {
                self.runtime.last_ack.ack_bitmap << shift
            };
            self.runtime.last_ack = AckFeedback {
                highest_ack_tick: ack.highest_ack_tick,
                ack_bitmap: shifted_prev | ack.ack_bitmap,
            };
        } else if ack.highest_ack_tick == self.runtime.last_ack.highest_ack_tick {
            self.runtime.last_ack.ack_bitmap |= ack.ack_bitmap;
        }

        let before = self.runtime.pending_frames.len();
        self.runtime
            .pending_frames
            .retain(|&tick, _| !ack.is_acked(tick));
        before - self.runtime.pending_frames.len()
    }

    pub fn encode_packet(&self) -> Result<Vec<u8>, RedundancyCodecError> {
        let max_frames = self
            .config
            .max_redundancy_per_packet
            .min(MAX_ALLOWED_REDUNDANCY_PER_PACKET)
            .min(self.config.effective_window_frames());
        if self.runtime.pending_frames.is_empty() || max_frames == 0 {
            return Err(RedundancyCodecError::InvalidFrameCount);
        }
        if self.config.max_packet_bytes < PACKET_HEADER_BYTES {
            return Err(RedundancyCodecError::PacketTooLarge);
        }

        let mut selected: Vec<&ClientInputFrame> = Vec::new();
        let mut total_bytes = PACKET_HEADER_BYTES;

        for frame in self.runtime.pending_frames.values().rev() {
            if selected.len() >= max_frames {
                break;
            }
            let frame_size = frame
                .encoded_size()
                .ok_or(RedundancyCodecError::PacketTooLarge)?;
            if let Some(next_total) = total_bytes.checked_add(frame_size)
                && next_total <= self.config.max_packet_bytes
            {
                total_bytes = next_total;
                selected.push(frame);
            }
        }

        if selected.is_empty() {
            return Err(RedundancyCodecError::PacketTooLarge);
        }

        selected.reverse();

        let frame_count =
            u16::try_from(selected.len()).map_err(|_| RedundancyCodecError::InvalidFrameCount)?;

        let mut out = Vec::with_capacity(total_bytes);
        out.extend_from_slice(&PACKET_MAGIC);
        out.push(PACKET_VERSION);
        out.push(PACKET_RESERVED);
        out.extend_from_slice(&frame_count.to_le_bytes());

        for frame in selected {
            let payload_len = u16::try_from(frame.payload.len())
                .map_err(|_| RedundancyCodecError::PayloadTooLarge)?;
            out.extend_from_slice(&frame.tick.to_le_bytes());
            out.extend_from_slice(&frame.buttons_mask.to_le_bytes());
            out.extend_from_slice(&frame.move_x_q15.to_le_bytes());
            out.extend_from_slice(&frame.move_y_q15.to_le_bytes());
            out.extend_from_slice(&payload_len.to_le_bytes());
            out.extend_from_slice(&frame.payload);
        }

        Ok(out)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(CLIENT_INPUT_REDUNDANCY_ENCODER_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.runtime = EncoderRuntimeState::default();
    }
}

impl PieParticipant for ClientInputRedundancyEncoder {
    fn participant_name(&self) -> &'static str {
        "net_client_input_redundancy_encoder"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(EncoderPieSnapshot {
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DecoderRuntimeState {
    has_received: bool,
    highest_received_tick: u32,
    received_bitmap: u64,
}

impl DecoderRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.has_received);
        hasher.write_u32(self.highest_received_tick);
        hasher.write_u64(self.received_bitmap);
    }
}

#[derive(Debug, Clone)]
struct DecoderPieSnapshot {
    config: RedundancyConfig,
    runtime: DecoderRuntimeState,
}

#[derive(Debug, Clone)]
pub struct ClientInputRedundancyDecoder {
    config: RedundancyConfig,
    runtime: DecoderRuntimeState,
    pie_snapshot: Option<Box<DecoderPieSnapshot>>,
}

impl ClientInputRedundancyDecoder {
    #[must_use]
    pub fn new(config: RedundancyConfig) -> Self {
        Self {
            config,
            runtime: DecoderRuntimeState::default(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> RedundancyConfig {
        self.config
    }

    #[must_use]
    pub const fn has_received(&self) -> bool {
        self.runtime.has_received
    }

    #[must_use]
    pub const fn ack_feedback(&self) -> AckFeedback {
        if !self.runtime.has_received {
            AckFeedback {
                highest_ack_tick: 0,
                ack_bitmap: 0,
            }
        } else {
            AckFeedback {
                highest_ack_tick: self.runtime.highest_received_tick,
                ack_bitmap: self.runtime.received_bitmap,
            }
        }
    }

    pub fn decode_packet(
        &mut self,
        bytes: &[u8],
    ) -> Result<DecodePacketOutcome, RedundancyCodecError> {
        if bytes.len() > self.config.max_packet_bytes {
            return Err(RedundancyCodecError::PacketTooLarge);
        }
        if bytes.len() < PACKET_HEADER_BYTES {
            return Err(RedundancyCodecError::PacketTruncated);
        }
        if bytes[0..4] != PACKET_MAGIC || bytes[4] != PACKET_VERSION || bytes[5] != PACKET_RESERVED
        {
            return Err(RedundancyCodecError::PacketTruncated);
        }

        let frame_count = usize::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        if frame_count == 0
            || frame_count > self.config.max_redundancy_per_packet
            || frame_count > MAX_ALLOWED_REDUNDANCY_PER_PACKET
        {
            return Err(RedundancyCodecError::InvalidFrameCount);
        }

        let remaining_bytes = bytes.len() - PACKET_HEADER_BYTES;
        let max_possible_frames = remaining_bytes / FRAME_HEADER_BYTES;
        if frame_count > max_possible_frames {
            return Err(RedundancyCodecError::PacketTruncated);
        }

        let mut parsed_frames = Vec::with_capacity(frame_count);
        let mut offset = PACKET_HEADER_BYTES;

        for _ in 0..frame_count {
            let header_end = offset
                .checked_add(FRAME_HEADER_BYTES)
                .ok_or(RedundancyCodecError::PacketTruncated)?;
            if header_end > bytes.len() {
                return Err(RedundancyCodecError::PacketTruncated);
            }

            let tick = u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]);
            if tick.checked_add(1).is_none() {
                return Err(RedundancyCodecError::TickOverflow);
            }

            let buttons_mask = u32::from_le_bytes([
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ]);
            let move_x_q15 = i16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]);
            let move_y_q15 = i16::from_le_bytes([bytes[offset + 10], bytes[offset + 11]]);
            let payload_len =
                usize::from(u16::from_le_bytes([bytes[offset + 12], bytes[offset + 13]]));

            if payload_len > self.config.max_payload_bytes {
                return Err(RedundancyCodecError::PayloadTooLarge);
            }

            let payload_end = header_end
                .checked_add(payload_len)
                .ok_or(RedundancyCodecError::PacketTruncated)?;
            if payload_end > bytes.len() {
                return Err(RedundancyCodecError::PacketTruncated);
            }

            let payload = bytes[header_end..payload_end].to_vec();
            parsed_frames.push(ClientInputFrame {
                tick,
                buttons_mask,
                move_x_q15,
                move_y_q15,
                payload,
            });
            offset = payload_end;
        }

        if offset != bytes.len() {
            return Err(RedundancyCodecError::PacketTruncated);
        }

        parsed_frames.sort_by_key(|frame| frame.tick);

        let window = self.config.effective_window_frames();
        let window_mask = self.config.window_mask();
        let mut recovered_frames = Vec::new();
        let mut duplicate_count: u32 = 0;
        let mut dropped_too_old: u32 = 0;

        for frame in parsed_frames {
            if !self.runtime.has_received {
                self.runtime.has_received = true;
                self.runtime.highest_received_tick = frame.tick;
                self.runtime.received_bitmap = 1_u64 & window_mask;
                recovered_frames.push(frame);
                continue;
            }

            if frame.tick > self.runtime.highest_received_tick {
                let shift = frame.tick - self.runtime.highest_received_tick;
                let shifted = if shift >= 64 {
                    0
                } else {
                    self.runtime.received_bitmap << shift
                };
                self.runtime.received_bitmap = (shifted | 1_u64) & window_mask;
                self.runtime.highest_received_tick = frame.tick;
                recovered_frames.push(frame);
            } else {
                let delta = self.runtime.highest_received_tick - frame.tick;
                if delta >= window as u32 {
                    dropped_too_old = dropped_too_old.saturating_add(1);
                } else {
                    let bit = 1_u64 << delta;
                    if (self.runtime.received_bitmap & bit) != 0 {
                        duplicate_count = duplicate_count.saturating_add(1);
                    } else {
                        self.runtime.received_bitmap |= bit;
                        recovered_frames.push(frame);
                    }
                }
            }
        }

        Ok(DecodePacketOutcome {
            recovered_frames,
            duplicate_count,
            dropped_too_old,
            ack_feedback: self.ack_feedback(),
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(CLIENT_INPUT_REDUNDANCY_DECODER_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.runtime = DecoderRuntimeState::default();
    }
}

impl PieParticipant for ClientInputRedundancyDecoder {
    fn participant_name(&self) -> &'static str {
        "net_client_input_redundancy_decoder"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(DecoderPieSnapshot {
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

    fn sample_frame(tick: u32, payload: &[u8]) -> ClientInputFrame {
        ClientInputFrame {
            tick,
            buttons_mask: tick.wrapping_mul(17) ^ 0xA5A5_0001,
            move_x_q15: ((tick % 1000) as i16).saturating_sub(500),
            move_y_q15: -(((tick % 700) as i16).saturating_sub(350)),
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn ack_feedback_bitmap_checks_boundaries() {
        let empty = AckFeedback::default();
        assert!(!empty.is_acked(0));
        assert!(!empty.is_acked(1));

        let ack_zero = AckFeedback {
            highest_ack_tick: 0,
            ack_bitmap: 1,
        };
        assert!(ack_zero.is_acked(0));
        assert!(!ack_zero.is_acked(1));

        let ack = AckFeedback {
            highest_ack_tick: 100,
            ack_bitmap: (1_u64 << 0) | (1_u64 << 2) | (1_u64 << 63),
        };
        assert!(ack.is_acked(100));
        assert!(!ack.is_acked(99));
        assert!(ack.is_acked(98));
        assert!(ack.is_acked(37));
        assert!(!ack.is_acked(36));
        assert!(!ack.is_acked(101));
    }

    #[test]
    fn encoder_and_decoder_domain_hashes_are_isolated() {
        let cfg = RedundancyConfig::default();
        let encoder = ClientInputRedundancyEncoder::new(cfg);
        let decoder = ClientInputRedundancyDecoder::new(cfg);
        assert_ne!(encoder.state_hash(), decoder.state_hash());
    }

    #[test]
    fn encoder_rejects_empty_and_overflow_ticks() {
        let cfg = RedundancyConfig::default();
        let mut encoder = ClientInputRedundancyEncoder::new(cfg);
        assert_eq!(
            encoder.encode_packet(),
            Err(RedundancyCodecError::InvalidFrameCount)
        );
        assert_eq!(
            encoder.push_frame(sample_frame(u32::MAX, b"x")),
            Err(RedundancyCodecError::TickOverflow)
        );
    }
}
