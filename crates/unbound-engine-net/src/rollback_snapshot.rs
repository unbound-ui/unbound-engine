use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, blake3_hash};

use crate::types::PPM_SCALE;

pub const DEFAULT_ROLLBACK_SNAPSHOT_CAPACITY: usize = 64;
pub const MAX_ROLLBACK_SNAPSHOT_CAPACITY: usize = 1024;
pub const DEFAULT_KEYFRAME_INTERVAL: usize = 8;
pub const DEFAULT_MAX_ROLLBACK_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ROLLBACK_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

const RLE_HEADER_BYTES: usize = 4;
const RLE_MAX_LITERAL_LEN: usize = 128;
const RLE_MIN_REPEAT_LEN: usize = 3;
const RLE_MAX_REPEAT_LEN: usize = 129;
const RLE_REPEAT_TAG_BASE: u8 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackSnapshotConfig {
    pub capacity: usize,
    pub keyframe_interval: usize,
    pub max_snapshot_bytes: usize,
}

impl RollbackSnapshotConfig {
    #[must_use]
    pub const fn new(capacity: usize, keyframe_interval: usize, max_snapshot_bytes: usize) -> Self {
        Self {
            capacity,
            keyframe_interval,
            max_snapshot_bytes,
        }
    }

    pub fn validate(&self) -> Result<(), RollbackSnapshotError> {
        if self.capacity == 0 || self.capacity > MAX_ROLLBACK_SNAPSHOT_CAPACITY {
            return Err(RollbackSnapshotError::InvalidConfig {
                field: "capacity",
                reason: format!(
                    "must be in 1..={MAX_ROLLBACK_SNAPSHOT_CAPACITY}, got {}",
                    self.capacity
                ),
            });
        }
        if self.keyframe_interval == 0 || self.keyframe_interval > self.capacity {
            return Err(RollbackSnapshotError::InvalidConfig {
                field: "keyframe_interval",
                reason: format!(
                    "must be in 1..={}, got {}",
                    self.capacity, self.keyframe_interval
                ),
            });
        }
        if self.max_snapshot_bytes == 0 || self.max_snapshot_bytes > MAX_ROLLBACK_SNAPSHOT_BYTES {
            return Err(RollbackSnapshotError::InvalidConfig {
                field: "max_snapshot_bytes",
                reason: format!(
                    "must be in 1..={MAX_ROLLBACK_SNAPSHOT_BYTES}, got {}",
                    self.max_snapshot_bytes
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotFrameKind {
    Keyframe,
    DeltaFrame,
}

impl SnapshotFrameKind {
    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Keyframe => 0,
            Self::DeltaFrame => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredSnapshotMeta {
    pub tick: u64,
    pub kind: SnapshotFrameKind,
    pub base_tick: Option<u64>,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub payload_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackRestoreResult {
    pub meta: StoredSnapshotMeta,
    pub payload: Vec<u8>,
    pub discarded_frames: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RollbackSnapshotMetrics {
    pub capacity: usize,
    pub stored_frames: usize,
    pub keyframe_count: usize,
    pub delta_frame_count: usize,
    pub raw_bytes_total: usize,
    pub compressed_bytes_total: usize,
    pub saved_bytes: usize,
    pub estimated_heap_bytes: usize,
    pub compression_ratio_ppm: u32,
    pub total_pushed: u64,
    pub evicted_count: u64,
    pub truncated_count: u64,
    pub rollback_count: u64,
    pub discarded_by_rollback: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackSnapshotError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    SnapshotTooLarge {
        len: usize,
        max: usize,
    },
    DuplicateTick {
        tick: u64,
    },
    OutOfOrderTick {
        tick: u64,
        latest_tick: u64,
    },
    SnapshotNotFound {
        tick: u64,
    },
    MissingBaseKeyframe {
        tick: u64,
        base_tick: u64,
    },
    CorruptedEncoding {
        reason: String,
    },
    ChecksumMismatch {
        tick: u64,
        expected: [u8; 32],
        actual: [u8; 32],
    },
}

impl fmt::Display for RollbackSnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid rollback snapshot config `{field}`: {reason}")
            }
            Self::SnapshotTooLarge { len, max } => {
                write!(f, "snapshot size {len} exceeds maximum {max} bytes")
            }
            Self::DuplicateTick { tick } => {
                write!(f, "duplicate snapshot tick {tick}")
            }
            Self::OutOfOrderTick { tick, latest_tick } => {
                write!(
                    f,
                    "out-of-order snapshot tick {tick} precedes latest tick {latest_tick}"
                )
            }
            Self::SnapshotNotFound { tick } => {
                write!(f, "rollback snapshot not found for tick {tick}")
            }
            Self::MissingBaseKeyframe { tick, base_tick } => {
                write!(
                    f,
                    "missing base keyframe tick {base_tick} required to decode delta tick {tick}"
                )
            }
            Self::CorruptedEncoding { reason } => {
                write!(f, "corrupted rollback snapshot encoding: {reason}")
            }
            Self::ChecksumMismatch { tick, .. } => {
                write!(f, "checksum mismatch while restoring snapshot tick {tick}")
            }
        }
    }
}

impl Error for RollbackSnapshotError {}

pub fn encode_keyframe_rle(raw: &[u8]) -> Result<Vec<u8>, RollbackSnapshotError> {
    if raw.len() > MAX_ROLLBACK_SNAPSHOT_BYTES {
        return Err(RollbackSnapshotError::SnapshotTooLarge {
            len: raw.len(),
            max: MAX_ROLLBACK_SNAPSHOT_BYTES,
        });
    }
    let raw_len_u32 =
        u32::try_from(raw.len()).map_err(|_| RollbackSnapshotError::SnapshotTooLarge {
            len: raw.len(),
            max: MAX_ROLLBACK_SNAPSHOT_BYTES,
        })?;

    let mut out = Vec::with_capacity(RLE_HEADER_BYTES + raw.len().min(64));
    out.extend_from_slice(&raw_len_u32.to_le_bytes());

    let mut index = 0;
    while index < raw.len() {
        let run_len = count_repeat_run(raw, index, RLE_MAX_REPEAT_LEN);
        if run_len >= RLE_MIN_REPEAT_LEN {
            let tag = RLE_REPEAT_TAG_BASE + ((run_len - 2) as u8);
            out.push(tag);
            out.push(raw[index]);
            index += run_len;
            continue;
        }

        let lit_start = index;
        let mut lit_len = 0;
        while index + lit_len < raw.len() && lit_len < RLE_MAX_LITERAL_LEN {
            if count_repeat_run(raw, index + lit_len, RLE_MIN_REPEAT_LEN) >= RLE_MIN_REPEAT_LEN {
                break;
            }
            lit_len += 1;
        }
        let tag = (lit_len - 1) as u8;
        out.push(tag);
        out.extend_from_slice(&raw[lit_start..lit_start + lit_len]);
        index += lit_len;
    }

    Ok(out)
}

pub fn decode_keyframe_rle(
    encoded: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, RollbackSnapshotError> {
    if encoded.len() < RLE_HEADER_BYTES {
        return Err(RollbackSnapshotError::CorruptedEncoding {
            reason: "truncated rle header".to_string(),
        });
    }
    let expected_len =
        u32::from_le_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
    if expected_len > max_bytes {
        return Err(RollbackSnapshotError::SnapshotTooLarge {
            len: expected_len,
            max: max_bytes,
        });
    }

    let mut out = Vec::with_capacity(expected_len);
    let mut offset = RLE_HEADER_BYTES;
    while offset < encoded.len() {
        let tag = encoded[offset];
        offset += 1;
        if tag < RLE_REPEAT_TAG_BASE {
            let literal_len = usize::from(tag) + 1;
            if offset + literal_len > encoded.len() {
                return Err(RollbackSnapshotError::CorruptedEncoding {
                    reason: "truncated literal run in rle stream".to_string(),
                });
            }
            if out.len() + literal_len > expected_len {
                return Err(RollbackSnapshotError::CorruptedEncoding {
                    reason: "literal run exceeds declared snapshot length".to_string(),
                });
            }
            out.extend_from_slice(&encoded[offset..offset + literal_len]);
            offset += literal_len;
        } else {
            let repeat_len = usize::from(tag - RLE_REPEAT_TAG_BASE) + 2;
            if offset >= encoded.len() {
                return Err(RollbackSnapshotError::CorruptedEncoding {
                    reason: "truncated repeat run byte in rle stream".to_string(),
                });
            }
            if out.len() + repeat_len > expected_len {
                return Err(RollbackSnapshotError::CorruptedEncoding {
                    reason: "repeat run exceeds declared snapshot length".to_string(),
                });
            }
            let value = encoded[offset];
            offset += 1;
            out.resize(out.len() + repeat_len, value);
        }
    }

    if out.len() != expected_len {
        return Err(RollbackSnapshotError::CorruptedEncoding {
            reason: format!(
                "decoded length {} does not match header length {expected_len}",
                out.len()
            ),
        });
    }

    Ok(out)
}

pub fn encode_xor_delta_rle(base: &[u8], target: &[u8]) -> Result<Vec<u8>, RollbackSnapshotError> {
    if target.len() > MAX_ROLLBACK_SNAPSHOT_BYTES {
        return Err(RollbackSnapshotError::SnapshotTooLarge {
            len: target.len(),
            max: MAX_ROLLBACK_SNAPSHOT_BYTES,
        });
    }
    let mut xor_stream = Vec::with_capacity(target.len());
    for (idx, &target_byte) in target.iter().enumerate() {
        let base_byte = base.get(idx).copied().unwrap_or(0);
        xor_stream.push(base_byte ^ target_byte);
    }
    encode_keyframe_rle(&xor_stream)
}

pub fn decode_xor_delta_rle(
    base: &[u8],
    encoded: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, RollbackSnapshotError> {
    let mut restored = decode_keyframe_rle(encoded, max_bytes)?;
    for (idx, byte) in restored.iter_mut().enumerate() {
        let base_byte = base.get(idx).copied().unwrap_or(0);
        *byte ^= base_byte;
    }
    Ok(restored)
}

fn count_repeat_run(bytes: &[u8], start: usize, max_len: usize) -> usize {
    let Some(&first) = bytes.get(start) else {
        return 0;
    };
    let limit = (bytes.len() - start).min(max_len);
    let mut len = 1;
    while len < limit && bytes[start + len] == first {
        len += 1;
    }
    len
}

#[derive(Debug, Clone)]
struct StoredSnapshotSlot {
    tick: u64,
    kind: SnapshotFrameKind,
    base_tick: Option<u64>,
    raw_bytes: usize,
    payload_hash: [u8; 32],
    encoded: Vec<u8>,
}

impl StoredSnapshotSlot {
    #[must_use]
    fn meta(&self) -> StoredSnapshotMeta {
        StoredSnapshotMeta {
            tick: self.tick,
            kind: self.kind,
            base_tick: self.base_tick,
            raw_bytes: self.raw_bytes,
            compressed_bytes: self.encoded.len(),
            payload_hash: self.payload_hash,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompressedRollbackSnapshotRing {
    config: RollbackSnapshotConfig,
    slots: Vec<Option<StoredSnapshotSlot>>,
    head_index: usize,
    len: usize,
    total_pushed: u64,
    evicted_count: u64,
    truncated_count: u64,
    rollback_count: u64,
    discarded_by_rollback: u64,
}

impl CompressedRollbackSnapshotRing {
    pub fn new(config: RollbackSnapshotConfig) -> Result<Self, RollbackSnapshotError> {
        config.validate()?;
        Ok(Self {
            config,
            slots: vec![None; config.capacity],
            head_index: 0,
            len: 0,
            total_pushed: 0,
            evicted_count: 0,
            truncated_count: 0,
            rollback_count: 0,
            discarded_by_rollback: 0,
        })
    }

    #[must_use]
    pub const fn config(&self) -> RollbackSnapshotConfig {
        self.config
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.config.capacity
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn oldest_tick(&self) -> Option<u64> {
        self.slot_at_offset(0).map(|slot| slot.tick)
    }

    #[must_use]
    pub fn latest_tick(&self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        self.slot_at_offset(self.len - 1).map(|slot| slot.tick)
    }

    #[must_use]
    pub fn oldest_meta(&self) -> Option<StoredSnapshotMeta> {
        self.slot_at_offset(0).map(StoredSnapshotSlot::meta)
    }

    #[must_use]
    pub fn latest_meta(&self) -> Option<StoredSnapshotMeta> {
        if self.len == 0 {
            return None;
        }
        self.slot_at_offset(self.len - 1)
            .map(StoredSnapshotSlot::meta)
    }

    #[must_use]
    pub fn contains_tick(&self, tick: u64) -> bool {
        self.find_offset_by_tick(tick).is_some()
    }

    #[must_use]
    pub fn snapshot_meta(&self, tick: u64) -> Option<StoredSnapshotMeta> {
        let offset = self.find_offset_by_tick(tick)?;
        self.slot_at_offset(offset).map(StoredSnapshotSlot::meta)
    }

    pub fn push_snapshot(
        &mut self,
        tick: u64,
        payload: &[u8],
    ) -> Result<StoredSnapshotMeta, RollbackSnapshotError> {
        if payload.len() > self.config.max_snapshot_bytes {
            return Err(RollbackSnapshotError::SnapshotTooLarge {
                len: payload.len(),
                max: self.config.max_snapshot_bytes,
            });
        }

        if let Some(latest) = self.latest_tick() {
            if tick == latest {
                return Err(RollbackSnapshotError::DuplicateTick { tick });
            }
            if tick < latest {
                return Err(RollbackSnapshotError::OutOfOrderTick {
                    tick,
                    latest_tick: latest,
                });
            }
        }

        if self.len == self.config.capacity {
            self.evict_oldest(true)?;
        }

        let payload_hash = blake3_hash(payload);
        let keyframe_encoded = encode_keyframe_rle(payload)?;

        let mut chosen_kind = SnapshotFrameKind::Keyframe;
        let mut chosen_base_tick = None;
        let mut chosen_encoded = keyframe_encoded;

        if self.config.keyframe_interval > 1
            && let Some((base_offset, base_tick)) = self.latest_keyframe_position()
        {
            let frames_since_keyframe = self.len - base_offset;
            if frames_since_keyframe < self.config.keyframe_interval
                && let Some(base_slot) = self.slot_at_offset(base_offset)
            {
                let base_bytes =
                    decode_keyframe_rle(&base_slot.encoded, self.config.max_snapshot_bytes)?;
                let delta_encoded = encode_xor_delta_rle(&base_bytes, payload)?;
                if delta_encoded.len() < chosen_encoded.len() {
                    chosen_kind = SnapshotFrameKind::DeltaFrame;
                    chosen_base_tick = Some(base_tick);
                    chosen_encoded = delta_encoded;
                }
            }
        }

        let slot = StoredSnapshotSlot {
            tick,
            kind: chosen_kind,
            base_tick: chosen_base_tick,
            raw_bytes: payload.len(),
            payload_hash,
            encoded: chosen_encoded,
        };
        let meta = slot.meta();
        let physical_idx = self.physical_index(self.len);
        self.slots[physical_idx] = Some(slot);
        self.len += 1;
        self.total_pushed = self.total_pushed.saturating_add(1);
        Ok(meta)
    }

    pub fn restore_snapshot(&self, tick: u64) -> Result<Vec<u8>, RollbackSnapshotError> {
        let offset = self
            .find_offset_by_tick(tick)
            .ok_or(RollbackSnapshotError::SnapshotNotFound { tick })?;
        let slot = self
            .slot_at_offset(offset)
            .ok_or(RollbackSnapshotError::SnapshotNotFound { tick })?;

        let decoded = match slot.kind {
            SnapshotFrameKind::Keyframe => {
                decode_keyframe_rle(&slot.encoded, self.config.max_snapshot_bytes)?
            }
            SnapshotFrameKind::DeltaFrame => {
                let base_tick = slot
                    .base_tick
                    .ok_or(RollbackSnapshotError::CorruptedEncoding {
                        reason: format!("delta frame at tick {tick} missing base_tick"),
                    })?;
                let base_offset = self
                    .find_offset_by_tick(base_tick)
                    .ok_or(RollbackSnapshotError::MissingBaseKeyframe { tick, base_tick })?;
                let base_slot = self
                    .slot_at_offset(base_offset)
                    .ok_or(RollbackSnapshotError::MissingBaseKeyframe { tick, base_tick })?;
                if base_slot.kind != SnapshotFrameKind::Keyframe {
                    return Err(RollbackSnapshotError::MissingBaseKeyframe { tick, base_tick });
                }
                let base_bytes =
                    decode_keyframe_rle(&base_slot.encoded, self.config.max_snapshot_bytes)?;
                decode_xor_delta_rle(&base_bytes, &slot.encoded, self.config.max_snapshot_bytes)?
            }
        };

        let actual_hash = blake3_hash(&decoded);
        if actual_hash != slot.payload_hash {
            return Err(RollbackSnapshotError::ChecksumMismatch {
                tick,
                expected: slot.payload_hash,
                actual: actual_hash,
            });
        }
        Ok(decoded)
    }

    pub fn restore_latest(
        &self,
    ) -> Result<Option<(StoredSnapshotMeta, Vec<u8>)>, RollbackSnapshotError> {
        let Some(meta) = self.latest_meta() else {
            return Ok(None);
        };
        let payload = self.restore_snapshot(meta.tick)?;
        Ok(Some((meta, payload)))
    }

    pub fn restore_oldest(
        &self,
    ) -> Result<Option<(StoredSnapshotMeta, Vec<u8>)>, RollbackSnapshotError> {
        let Some(meta) = self.oldest_meta() else {
            return Ok(None);
        };
        let payload = self.restore_snapshot(meta.tick)?;
        Ok(Some((meta, payload)))
    }

    pub fn truncate_confirmed(
        &mut self,
        confirmed_tick: u64,
    ) -> Result<usize, RollbackSnapshotError> {
        let mut removed = 0;
        while let Some(oldest) = self.oldest_tick() {
            if oldest >= confirmed_tick {
                break;
            }
            self.evict_oldest(false)?;
            removed += 1;
        }
        Ok(removed)
    }

    pub fn rollback_to(
        &mut self,
        target_tick: u64,
    ) -> Result<RollbackRestoreResult, RollbackSnapshotError> {
        let payload = self.restore_snapshot(target_tick)?;
        let target_offset = self
            .find_offset_by_tick(target_tick)
            .ok_or(RollbackSnapshotError::SnapshotNotFound { tick: target_tick })?;
        let meta = self
            .slot_at_offset(target_offset)
            .ok_or(RollbackSnapshotError::SnapshotNotFound { tick: target_tick })?
            .meta();

        let new_len = target_offset + 1;
        let discarded_frames = self.len - new_len;
        for offset in new_len..self.len {
            let idx = self.physical_index(offset);
            self.slots[idx] = None;
        }
        self.len = new_len;
        self.rollback_count = self.rollback_count.saturating_add(1);
        self.discarded_by_rollback = self
            .discarded_by_rollback
            .saturating_add(discarded_frames as u64);

        Ok(RollbackRestoreResult {
            meta,
            payload,
            discarded_frames,
        })
    }

    pub fn reset(&mut self) {
        self.slots.fill(None);
        self.head_index = 0;
        self.len = 0;
        self.total_pushed = 0;
        self.evicted_count = 0;
        self.truncated_count = 0;
        self.rollback_count = 0;
        self.discarded_by_rollback = 0;
    }

    #[must_use]
    pub fn metrics(&self) -> RollbackSnapshotMetrics {
        let mut keyframe_count = 0;
        let mut delta_frame_count = 0;
        let mut raw_bytes_total = 0;
        let mut compressed_bytes_total = 0;
        let mut encoded_capacity_bytes = 0;

        for offset in 0..self.len {
            if let Some(slot) = self.slot_at_offset(offset) {
                match slot.kind {
                    SnapshotFrameKind::Keyframe => keyframe_count += 1,
                    SnapshotFrameKind::DeltaFrame => delta_frame_count += 1,
                }
                raw_bytes_total += slot.raw_bytes;
                compressed_bytes_total += slot.encoded.len();
                encoded_capacity_bytes += slot.encoded.capacity();
            }
        }

        let compression_ratio_ppm = if raw_bytes_total == 0 {
            PPM_SCALE
        } else {
            let scaled = (compressed_bytes_total as u128).saturating_mul(u128::from(PPM_SCALE))
                / (raw_bytes_total as u128);
            u32::try_from(scaled).unwrap_or(u32::MAX)
        };

        let slot_vec_bytes =
            self.slots.capacity() * std::mem::size_of::<Option<StoredSnapshotSlot>>();
        let estimated_heap_bytes = slot_vec_bytes + encoded_capacity_bytes;

        RollbackSnapshotMetrics {
            capacity: self.config.capacity,
            stored_frames: self.len,
            keyframe_count,
            delta_frame_count,
            raw_bytes_total,
            compressed_bytes_total,
            saved_bytes: raw_bytes_total.saturating_sub(compressed_bytes_total),
            estimated_heap_bytes,
            compression_ratio_ppm,
            total_pushed: self.total_pushed,
            evicted_count: self.evicted_count,
            truncated_count: self.truncated_count,
            rollback_count: self.rollback_count,
            discarded_by_rollback: self.discarded_by_rollback,
        }
    }

    #[must_use]
    pub fn deterministic_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.config.capacity as u64);
        hasher.write_u64(self.config.keyframe_interval as u64);
        hasher.write_u64(self.config.max_snapshot_bytes as u64);
        hasher.write_u64(self.len as u64);
        hasher.write_u64(self.total_pushed);
        hasher.write_u64(self.evicted_count);
        hasher.write_u64(self.truncated_count);
        hasher.write_u64(self.rollback_count);
        hasher.write_u64(self.discarded_by_rollback);

        for offset in 0..self.len {
            if let Some(slot) = self.slot_at_offset(offset) {
                hasher.write_u64(slot.tick);
                hasher.write_u32(u32::from(slot.kind.tag()));
                match slot.base_tick {
                    Some(base_tick) => {
                        hasher.write_bool(true);
                        hasher.write_u64(base_tick);
                    }
                    None => {
                        hasher.write_bool(false);
                    }
                }
                hasher.write_u64(slot.raw_bytes as u64);
                hasher.write_bytes(&slot.payload_hash);
                hasher.write_u64(slot.encoded.len() as u64);
                hasher.write_bytes(&slot.encoded);
            }
        }

        hasher.finalize()
    }

    #[must_use]
    fn physical_index(&self, offset: usize) -> usize {
        (self.head_index + offset) % self.config.capacity
    }

    #[must_use]
    fn slot_at_offset(&self, offset: usize) -> Option<&StoredSnapshotSlot> {
        if offset >= self.len {
            return None;
        }
        self.slots[self.physical_index(offset)].as_ref()
    }

    #[must_use]
    fn find_offset_by_tick(&self, tick: u64) -> Option<usize> {
        let mut low = 0;
        let mut high = self.len;
        while low < high {
            let mid = low + (high - low) / 2;
            let mid_tick = self.slot_at_offset(mid)?.tick;
            if mid_tick < tick {
                low = mid + 1;
            } else if mid_tick > tick {
                high = mid;
            } else {
                return Some(mid);
            }
        }
        None
    }

    #[must_use]
    fn latest_keyframe_position(&self) -> Option<(usize, u64)> {
        for offset in (0..self.len).rev() {
            if let Some(slot) = self.slot_at_offset(offset)
                && slot.kind == SnapshotFrameKind::Keyframe
            {
                return Some((offset, slot.tick));
            }
        }
        None
    }

    fn evict_oldest(&mut self, count_as_eviction: bool) -> Result<(), RollbackSnapshotError> {
        if self.len == 0 {
            return Ok(());
        }

        let oldest_idx = self.head_index;
        let evicted = self.slots[oldest_idx].take();
        if let Some(evicted_slot) = evicted
            && evicted_slot.kind == SnapshotFrameKind::Keyframe
            && self.len > 1
        {
            self.reanchor_dependents(&evicted_slot)?;
        }

        self.len -= 1;
        if self.len == 0 {
            self.head_index = 0;
        } else {
            self.head_index = (self.head_index + 1) % self.config.capacity;
        }

        if count_as_eviction {
            self.evicted_count = self.evicted_count.saturating_add(1);
        } else {
            self.truncated_count = self.truncated_count.saturating_add(1);
        }
        Ok(())
    }

    fn reanchor_dependents(
        &mut self,
        evicted_keyframe: &StoredSnapshotSlot,
    ) -> Result<(), RollbackSnapshotError> {
        let mut dependent_offsets = Vec::new();
        for offset in 1..self.len {
            if let Some(slot) = self.slot_at_offset(offset)
                && slot.kind == SnapshotFrameKind::DeltaFrame
                && slot.base_tick == Some(evicted_keyframe.tick)
            {
                dependent_offsets.push(offset);
            }
        }
        if dependent_offsets.is_empty() {
            return Ok(());
        }

        let old_base_bytes =
            decode_keyframe_rle(&evicted_keyframe.encoded, self.config.max_snapshot_bytes)?;

        let first_offset = dependent_offsets[0];
        let first_idx = self.physical_index(first_offset);
        let (promoted_tick, promoted_bytes) = {
            let Some(slot) = self.slots[first_idx].as_mut() else {
                return Ok(());
            };
            let full_bytes = decode_xor_delta_rle(
                &old_base_bytes,
                &slot.encoded,
                self.config.max_snapshot_bytes,
            )?;
            let new_encoded = encode_keyframe_rle(&full_bytes)?;
            slot.kind = SnapshotFrameKind::Keyframe;
            slot.base_tick = None;
            slot.encoded = new_encoded;
            (slot.tick, full_bytes)
        };

        for &dep_offset in &dependent_offsets[1..] {
            let dep_idx = self.physical_index(dep_offset);
            let Some(slot) = self.slots[dep_idx].as_mut() else {
                continue;
            };
            let full_bytes = decode_xor_delta_rle(
                &old_base_bytes,
                &slot.encoded,
                self.config.max_snapshot_bytes,
            )?;
            let keyframe_encoded = encode_keyframe_rle(&full_bytes)?;
            let delta_encoded = encode_xor_delta_rle(&promoted_bytes, &full_bytes)?;
            if delta_encoded.len() < keyframe_encoded.len() {
                slot.kind = SnapshotFrameKind::DeltaFrame;
                slot.base_tick = Some(promoted_tick);
                slot.encoded = delta_encoded;
            } else {
                slot.kind = SnapshotFrameKind::Keyframe;
                slot.base_tick = None;
                slot.encoded = keyframe_encoded;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CompressedRollbackSnapshotRing, DEFAULT_MAX_ROLLBACK_SNAPSHOT_BYTES,
        RollbackSnapshotConfig, RollbackSnapshotError, SnapshotFrameKind, decode_keyframe_rle,
        decode_xor_delta_rle, encode_keyframe_rle, encode_xor_delta_rle,
    };

    #[test]
    fn rle_and_xor_delta_roundtrip_edge_cases() {
        let cases: [&[u8]; 5] = [
            &[],
            &[42],
            &[7; 300],
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            &[0, 0, 0, 0, 1, 2, 3, 9, 9, 9, 9, 9, 4, 5, 0, 0, 0],
        ];
        for raw in cases {
            let encoded = encode_keyframe_rle(raw).expect("encode keyframe");
            let decoded =
                decode_keyframe_rle(&encoded, DEFAULT_MAX_ROLLBACK_SNAPSHOT_BYTES).expect("decode");
            assert_eq!(decoded, raw);
        }

        let base = vec![0x11_u8; 256];
        let mut target = base.clone();
        target[10] = 0xFF;
        target.extend_from_slice(&[0x22, 0x33, 0x44]);
        let delta = encode_xor_delta_rle(&base, &target).expect("encode delta");
        assert!(delta.len() < target.len() / 4);
        let restored = decode_xor_delta_rle(&base, &delta, DEFAULT_MAX_ROLLBACK_SNAPSHOT_BYTES)
            .expect("decode delta");
        assert_eq!(restored, target);

        let shorter = &base[..64];
        let shorter_delta = encode_xor_delta_rle(&base, shorter).expect("encode shorter delta");
        let restored_shorter =
            decode_xor_delta_rle(&base, &shorter_delta, DEFAULT_MAX_ROLLBACK_SNAPSHOT_BYTES)
                .expect("decode shorter");
        assert_eq!(restored_shorter, shorter);
    }

    #[test]
    fn checksum_mismatch_is_detected_when_slot_bytes_are_tampered() {
        let cfg = RollbackSnapshotConfig::new(8, 4, 4096);
        let mut ring = CompressedRollbackSnapshotRing::new(cfg).expect("valid config");
        ring.push_snapshot(1, &[1, 2, 3, 4, 5, 6, 7, 8])
            .expect("push");

        let slot = ring.slots[0].as_mut().expect("slot 0");
        slot.payload_hash[0] ^= 0xFF;

        let err = ring.restore_snapshot(1).expect_err("must detect tamper");
        assert!(matches!(
            err,
            RollbackSnapshotError::ChecksumMismatch { tick: 1, .. }
        ));
    }

    #[test]
    fn eviction_reanchors_dependent_deltas_without_data_loss() {
        let cfg = RollbackSnapshotConfig::new(4, 4, 4096);
        let mut ring = CompressedRollbackSnapshotRing::new(cfg).expect("valid config");

        let mut state = vec![0xAA_u8; 512];
        let mut expected = Vec::new();
        for tick in 1..=7_u64 {
            state[(tick as usize) * 7] ^= tick as u8;
            expected.push((tick, state.clone()));
            let meta = ring.push_snapshot(tick, &state).expect("push");
            if tick == 1 {
                assert_eq!(meta.kind, SnapshotFrameKind::Keyframe);
            }
        }

        assert_eq!(ring.oldest_tick(), Some(4));
        assert_eq!(ring.latest_tick(), Some(7));
        for (tick, payload) in expected.iter().skip(3) {
            let restored = ring
                .restore_snapshot(*tick)
                .expect("restore surviving tick");
            assert_eq!(&restored, payload);
        }
    }
}
