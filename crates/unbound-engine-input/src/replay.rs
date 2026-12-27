use std::collections::{BTreeMap, VecDeque};

use unbound_engine_core::{DeterministicHasher, HashLayer, LayerHashDiff, LayeredWorldHash, Vec2};

use crate::error::InputError;
use crate::queue::InputSource;
use crate::replay_mod_fingerprint::{
    REPLAY_MAX_ACTIVE_MODS, ReplayModEntryFingerprint, ReplayModMismatchPolicy,
    ReplayModMismatchReport, ReplayModStackFingerprint, check_replay_mod_compatibility,
};
use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, canonical_f32,
};

pub const REPLAY_MAGIC: &[u8; 8] = b"UBRPLY01";

pub const REPLAY_FORMAT_VERSION_V1: u16 = 1;

pub const REPLAY_FORMAT_VERSION_V2: u16 = 2;

pub const REPLAY_FORMAT_VERSION_V3: u16 = 3;

pub const REPLAY_FORMAT_VERSION: u16 = REPLAY_FORMAT_VERSION_V2;

pub const DEFAULT_REPRO_PRE_TICKS: u64 = 60;

pub const DEFAULT_REPRO_POST_TICKS: u64 = 10;

pub const DEFAULT_INPUT_WINDOW_PRE_TICKS: u64 = 5;

#[must_use]
pub const fn fold_blake3_to_u64(hash: &[u8; 32]) -> u64 {
    u64::from_le_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayHeader {
    pub format_version: u16,
    pub seed: u64,
    pub engine_version: String,
    pub map_id: String,
    pub tick_hz: u32,
    pub initial_world_hash: u64,
    pub initial_layered_hash: Option<LayeredWorldHash>,
    pub checkpoint_interval_ticks: u64,
    pub mod_fingerprint: Option<ReplayModStackFingerprint>,
}

impl ReplayHeader {
    #[must_use]
    pub fn new(
        seed: u64,
        engine_version: impl Into<String>,
        map_id: impl Into<String>,
        tick_hz: u32,
        initial_world_hash: u64,
        checkpoint_interval_ticks: u64,
    ) -> Self {
        Self {
            format_version: REPLAY_FORMAT_VERSION,
            seed,
            engine_version: engine_version.into(),
            map_id: map_id.into(),
            tick_hz,
            initial_world_hash,
            initial_layered_hash: None,
            checkpoint_interval_ticks,
            mod_fingerprint: None,
        }
    }

    #[must_use]
    pub fn new_layered(
        seed: u64,
        engine_version: impl Into<String>,
        map_id: impl Into<String>,
        tick_hz: u32,
        initial_layered_hash: LayeredWorldHash,
        checkpoint_interval_ticks: u64,
    ) -> Self {
        Self {
            format_version: REPLAY_FORMAT_VERSION_V2,
            seed,
            engine_version: engine_version.into(),
            map_id: map_id.into(),
            tick_hz,
            initial_world_hash: fold_blake3_to_u64(&initial_layered_hash.world_hash),
            initial_layered_hash: Some(initial_layered_hash),
            checkpoint_interval_ticks,
            mod_fingerprint: None,
        }
    }

    #[must_use]
    pub fn with_initial_layered_hash(mut self, layered_hash: LayeredWorldHash) -> Self {
        self.format_version = self.format_version.max(REPLAY_FORMAT_VERSION_V2);
        self.initial_world_hash = fold_blake3_to_u64(&layered_hash.world_hash);
        self.initial_layered_hash = Some(layered_hash);
        self
    }

    #[must_use]
    pub fn with_mod_fingerprint(mut self, fingerprint: ReplayModStackFingerprint) -> Self {
        self.format_version = self.format_version.max(REPLAY_FORMAT_VERSION_V3);
        self.mod_fingerprint = Some(fingerprint);
        self
    }

    pub fn check_mod_compatibility(
        &self,
        current: Option<&ReplayModStackFingerprint>,
        policy: ReplayModMismatchPolicy,
    ) -> Result<ReplayModMismatchReport, InputError> {
        check_replay_mod_compatibility(self.mod_fingerprint.as_ref(), current, policy)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplayDeltaFrame {
    pub tick: u64,
    pub active_source: InputSourceKind,
    pub changed_actions: BTreeMap<ActionId, ActionValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayCheckpoint {
    pub tick: u64,
    pub world_hash: u64,
    pub layered_hash: Option<LayeredWorldHash>,
}

impl ReplayCheckpoint {
    #[must_use]
    pub const fn legacy(tick: u64, world_hash: u64) -> Self {
        Self {
            tick,
            world_hash,
            layered_hash: None,
        }
    }

    #[must_use]
    pub const fn layered(tick: u64, layered_hash: LayeredWorldHash) -> Self {
        Self {
            tick,
            world_hash: fold_blake3_to_u64(&layered_hash.world_hash),
            layered_hash: Some(layered_hash),
        }
    }

    #[must_use]
    pub const fn with_both(tick: u64, world_hash: u64, layered_hash: LayeredWorldHash) -> Self {
        Self {
            tick,
            world_hash,
            layered_hash: Some(layered_hash),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceBracket {
    pub lo_tick: u64,
    pub hi_tick: u64,
    pub checkpoint_index: usize,
    pub expected_world_hash: u64,
    pub actual_world_hash: u64,
    pub expected_layered: Option<LayeredWorldHash>,
    pub actual_layered: Option<LayeredWorldHash>,
    pub divergent_layers: Vec<HashLayer>,
    pub layer_diffs: Vec<LayerHashDiff>,
}

impl DivergenceBracket {
    #[must_use]
    pub fn first_divergent_layer(&self) -> Option<HashLayer> {
        self.divergent_layers.first().copied()
    }

    #[must_use]
    pub const fn bracket(&self) -> (u64, u64) {
        (self.lo_tick, self.hi_tick)
    }

    #[must_use]
    pub const fn tick_span(&self) -> u64 {
        self.hi_tick.saturating_sub(self.lo_tick)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactTickDivergence {
    pub tick: u64,
    pub expected: LayeredWorldHash,
    pub actual: LayeredWorldHash,
    pub divergent_layers: Vec<HashLayer>,
    pub layer_diffs: Vec<LayerHashDiff>,
}

impl ExactTickDivergence {
    #[must_use]
    pub fn first_divergent_layer(&self) -> Option<HashLayer> {
        self.divergent_layers.first().copied()
    }
}

pub fn locate_divergence_bracket(
    expected: &[ReplayCheckpoint],
    actual: &[ReplayCheckpoint],
) -> Result<Option<DivergenceBracket>, InputError> {
    validate_monotonic_checkpoints(expected)?;
    validate_monotonic_checkpoints(actual)?;

    let mut last_matched_tick: u64 = 0;
    for (idx, exp) in expected.iter().enumerate() {
        let Ok(act_idx) = actual.binary_search_by_key(&exp.tick, |cp| cp.tick) else {
            continue;
        };
        let act = &actual[act_idx];
        if let Some(bracket) = compare_checkpoints(last_matched_tick, idx, exp, act) {
            return Ok(Some(bracket));
        }
        last_matched_tick = exp.tick;
    }

    Ok(None)
}

pub fn bisect_divergent_tick<F>(
    lo_tick: u64,
    hi_tick: u64,
    mut evaluate_tick: F,
) -> Option<ExactTickDivergence>
where
    F: FnMut(u64) -> (LayeredWorldHash, LayeredWorldHash),
{
    if lo_tick > hi_tick {
        return None;
    }

    let mut left = lo_tick;
    let mut right = hi_tick;
    let mut earliest: Option<ExactTickDivergence> = None;

    while left <= right {
        let mid = left + (right - left) / 2;
        let (expected, actual) = evaluate_tick(mid);
        if expected == actual {
            if mid == u64::MAX {
                break;
            }
            left = mid + 1;
        } else {
            let layer_diffs = expected.diff_layers(&actual);
            let divergent_layers = layer_diffs.iter().map(|d| d.layer).collect();
            earliest = Some(ExactTickDivergence {
                tick: mid,
                expected,
                actual,
                divergent_layers,
                layer_diffs,
            });
            if mid == 0 {
                break;
            }
            right = mid - 1;
        }
    }

    earliest
}

#[derive(Debug, Clone)]
pub struct ReplayDivergenceTracker {
    expected_by_tick: BTreeMap<u64, (usize, ReplayCheckpoint)>,
    last_matched_tick: u64,
    last_observed_tick: Option<u64>,
    first_divergence: Option<DivergenceBracket>,
}

impl ReplayDivergenceTracker {
    pub fn new(checkpoints: &[ReplayCheckpoint]) -> Result<Self, InputError> {
        validate_monotonic_checkpoints(checkpoints)?;
        let mut expected_by_tick = BTreeMap::new();
        for (idx, cp) in checkpoints.iter().enumerate() {
            expected_by_tick.insert(cp.tick, (idx, *cp));
        }
        Ok(Self {
            expected_by_tick,
            last_matched_tick: 0,
            last_observed_tick: None,
            first_divergence: None,
        })
    }

    pub fn from_replay(replay: &ReplayFile) -> Result<Self, InputError> {
        Self::new(&replay.checkpoints)
    }

    pub fn observe_layered(
        &mut self,
        tick: u64,
        actual: LayeredWorldHash,
    ) -> Result<Option<&DivergenceBracket>, InputError> {
        if !actual.verify_world_hash() {
            return Err(InputError::InvalidLayeredWorldHash { tick: Some(tick) });
        }
        self.record_observed_tick(tick)?;
        if self.first_divergence.is_some() {
            return Ok(self.first_divergence.as_ref());
        }
        if let Some(&(idx, expected)) = self.expected_by_tick.get(&tick) {
            let actual_cp = ReplayCheckpoint::layered(tick, actual);
            if let Some(bracket) =
                compare_checkpoints(self.last_matched_tick, idx, &expected, &actual_cp)
            {
                self.first_divergence = Some(bracket);
                return Ok(self.first_divergence.as_ref());
            }
            self.last_matched_tick = tick;
        }
        Ok(None)
    }

    pub fn observe_legacy(
        &mut self,
        tick: u64,
        actual_world_hash: u64,
    ) -> Result<Option<&DivergenceBracket>, InputError> {
        self.record_observed_tick(tick)?;
        if self.first_divergence.is_some() {
            return Ok(self.first_divergence.as_ref());
        }
        if let Some(&(idx, expected)) = self.expected_by_tick.get(&tick) {
            let actual_cp = ReplayCheckpoint::legacy(tick, actual_world_hash);
            if let Some(bracket) =
                compare_checkpoints(self.last_matched_tick, idx, &expected, &actual_cp)
            {
                self.first_divergence = Some(bracket);
                return Ok(self.first_divergence.as_ref());
            }
            self.last_matched_tick = tick;
        }
        Ok(None)
    }

    #[must_use]
    pub fn first_divergence(&self) -> Option<&DivergenceBracket> {
        self.first_divergence.as_ref()
    }

    #[must_use]
    pub const fn last_matched_tick(&self) -> u64 {
        self.last_matched_tick
    }

    #[must_use]
    pub const fn has_diverged(&self) -> bool {
        self.first_divergence.is_some()
    }

    fn record_observed_tick(&mut self, tick: u64) -> Result<(), InputError> {
        if let Some(prev) = self.last_observed_tick
            && tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: tick,
            });
        }
        self.last_observed_tick = Some(tick);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ReplayInputWindowEntry {
    pub tick: u64,
    pub active_source: InputSourceKind,
    pub action_id: ActionId,
    pub value: ActionValue,
}

impl PartialEq for ReplayInputWindowEntry {
    fn eq(&self, other: &Self) -> bool {
        self.tick == other.tick
            && self.active_source == other.active_source
            && self.action_id == other.action_id
            && self.value.bit_eq(&other.value)
    }
}

impl Eq for ReplayInputWindowEntry {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayStats {
    pub total_ticks: u64,
    pub sparse_frame_count: usize,
    pub checkpoint_count: usize,
    pub total_nonzero_edge_changes: u64,
    pub action_trigger_counts: BTreeMap<ActionId, u64>,
}

impl ReplayStats {
    #[must_use]
    pub fn trigger_count(&self, action: ActionId) -> u64 {
        self.action_trigger_counts
            .get(&action)
            .copied()
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplayFile {
    pub header: ReplayHeader,
    pub frames: Vec<ReplayDeltaFrame>,
    pub checkpoints: Vec<ReplayCheckpoint>,
    pub final_tick: u64,
    pub final_world_hash: u64,
    pub final_layered_hash: Option<LayeredWorldHash>,
}

impl ReplayFile {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.to_bytes_into(&mut buf);
        buf
    }

    pub fn to_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        let effective_version = if self.header.mod_fingerprint.is_some() {
            self.header.format_version.max(REPLAY_FORMAT_VERSION_V3)
        } else {
            self.header.format_version
        };
        out.extend_from_slice(REPLAY_MAGIC);
        write_u16(out, effective_version);
        write_u64(out, self.header.seed);
        write_str(out, &self.header.engine_version);
        write_str(out, &self.header.map_id);
        write_u32(out, self.header.tick_hz);
        write_u64(out, self.header.initial_world_hash);
        write_u64(out, self.header.checkpoint_interval_ticks);
        write_u64(out, self.final_tick);
        write_u64(out, self.final_world_hash);

        let is_v2 = effective_version >= REPLAY_FORMAT_VERSION_V2;
        let is_v3 = effective_version >= REPLAY_FORMAT_VERSION_V3;
        if is_v2 {
            write_opt_layered_hash(out, self.header.initial_layered_hash.as_ref());
            write_opt_layered_hash(out, self.final_layered_hash.as_ref());
        }
        if is_v3 {
            write_opt_mod_fingerprint(out, self.header.mod_fingerprint.as_ref());
        }

        write_u32(out, self.frames.len() as u32);
        for frame in &self.frames {
            write_u64(out, frame.tick);
            out.push(frame.active_source.to_u8());
            write_u32(out, frame.changed_actions.len() as u32);
            for (action_id, value) in &frame.changed_actions {
                write_u32(out, action_id.0);
                write_action_value(out, *value);
            }
        }

        write_u32(out, self.checkpoints.len() as u32);
        for cp in &self.checkpoints {
            write_u64(out, cp.tick);
            write_u64(out, cp.world_hash);
            if is_v2 {
                write_opt_layered_hash(out, cp.layered_hash.as_ref());
            }
        }

        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(out);
        let checksum = hasher.finish();
        write_u64(out, checksum);
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InputError> {
        if bytes.len() < REPLAY_MAGIC.len() + 8 {
            return Err(InputError::UnexpectedEof);
        }
        let payload_len = bytes.len() - 8;
        let payload = &bytes[..payload_len];
        let mut checksum_reader = ByteReader::new(&bytes[payload_len..]);
        let expected_checksum = checksum_reader.read_u64()?;

        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(payload);
        let actual_checksum = hasher.finish();
        if actual_checksum != expected_checksum {
            return Err(InputError::ChecksumMismatch {
                expected: expected_checksum,
                actual: actual_checksum,
            });
        }

        let mut reader = ByteReader::new(payload);
        let magic = reader.read_exact(REPLAY_MAGIC.len())?;
        if magic != REPLAY_MAGIC {
            return Err(InputError::InvalidReplayHeader("magic mismatch"));
        }
        let format_version = reader.read_u16()?;
        if format_version != REPLAY_FORMAT_VERSION_V1
            && format_version != REPLAY_FORMAT_VERSION_V2
            && format_version != REPLAY_FORMAT_VERSION_V3
        {
            return Err(InputError::UnsupportedReplayVersion {
                found: format_version,
                expected: REPLAY_FORMAT_VERSION_V3,
            });
        }
        let is_v2 = format_version >= REPLAY_FORMAT_VERSION_V2;
        let is_v3 = format_version >= REPLAY_FORMAT_VERSION_V3;

        let seed = reader.read_u64()?;
        let engine_version = reader.read_string()?;
        let map_id = reader.read_string()?;
        let tick_hz = reader.read_u32()?;
        let initial_world_hash = reader.read_u64()?;
        let checkpoint_interval_ticks = reader.read_u64()?;
        let final_tick = reader.read_u64()?;
        let final_world_hash = reader.read_u64()?;

        let initial_layered_hash = if is_v2 {
            reader.read_opt_layered_hash(None)?
        } else {
            None
        };
        let final_layered_hash = if is_v2 {
            reader.read_opt_layered_hash(Some(final_tick))?
        } else {
            None
        };
        let mod_fingerprint = if is_v3 {
            reader.read_opt_mod_fingerprint()?
        } else {
            None
        };

        let frame_count = reader.read_u32()? as usize;
        let mut frames = Vec::with_capacity(frame_count.min(4096));
        let mut prev_tick: Option<u64> = None;
        for _ in 0..frame_count {
            let tick = reader.read_u64()?;
            if let Some(prev) = prev_tick
                && tick <= prev
            {
                return Err(InputError::NonMonotonicTick {
                    previous: prev,
                    current: tick,
                });
            }
            prev_tick = Some(tick);

            let src_raw = reader.read_u8()?;
            let active_source = InputSourceKind::from_u8(src_raw)
                .ok_or(InputError::InvalidReplayHeader("invalid input source kind"))?;

            let action_count = reader.read_u32()? as usize;
            let mut changed_actions = BTreeMap::new();
            for _ in 0..action_count {
                let action_id = ActionId(reader.read_u32()?);
                let value = reader.read_action_value()?;
                changed_actions.insert(action_id, value);
            }
            frames.push(ReplayDeltaFrame {
                tick,
                active_source,
                changed_actions,
            });
        }

        let cp_count = reader.read_u32()? as usize;
        let mut checkpoints = Vec::with_capacity(cp_count.min(1024));
        let mut prev_cp_tick: Option<u64> = None;
        for _ in 0..cp_count {
            let tick = reader.read_u64()?;
            if let Some(prev) = prev_cp_tick
                && tick <= prev
            {
                return Err(InputError::NonMonotonicTick {
                    previous: prev,
                    current: tick,
                });
            }
            prev_cp_tick = Some(tick);
            let world_hash = reader.read_u64()?;
            let layered_hash = if is_v2 {
                reader.read_opt_layered_hash(Some(tick))?
            } else {
                None
            };
            checkpoints.push(ReplayCheckpoint {
                tick,
                world_hash,
                layered_hash,
            });
        }

        if reader.offset != payload.len() {
            return Err(InputError::InvalidReplayHeader(
                "trailing bytes in replay payload",
            ));
        }

        Ok(Self {
            header: ReplayHeader {
                format_version,
                seed,
                engine_version,
                map_id,
                tick_hz,
                initial_world_hash,
                initial_layered_hash,
                checkpoint_interval_ticks,
                mod_fingerprint,
            },
            frames,
            checkpoints,
            final_tick,
            final_world_hash,
            final_layered_hash,
        })
    }

    pub fn check_mod_compatibility(
        &self,
        current: Option<&ReplayModStackFingerprint>,
        policy: ReplayModMismatchPolicy,
    ) -> Result<ReplayModMismatchReport, InputError> {
        self.header.check_mod_compatibility(current, policy)
    }

    pub fn locate_divergence_against(
        &self,
        actual: &[ReplayCheckpoint],
    ) -> Result<Option<DivergenceBracket>, InputError> {
        locate_divergence_bracket(&self.checkpoints, actual)
    }

    pub fn locate_divergence_files(
        &self,
        other: &Self,
    ) -> Result<Option<DivergenceBracket>, InputError> {
        locate_divergence_bracket(&self.checkpoints, &other.checkpoints)
    }

    pub fn slice_repro_window(
        &self,
        divergent_tick: u64,
        pre_ticks: u64,
        post_ticks: u64,
    ) -> Result<Self, InputError> {
        let total_ticks = self.final_tick;
        if divergent_tick > total_ticks {
            return Err(InputError::InvalidReplayHeader(
                "divergent tick exceeds replay final tick",
            ));
        }

        let window_start = divergent_tick.saturating_sub(pre_ticks);
        let window_end = divergent_tick.saturating_add(post_ticks).min(total_ticks);

        let mut header = self.header.clone();
        header.format_version = if header.mod_fingerprint.is_some() {
            header.format_version.max(REPLAY_FORMAT_VERSION_V3)
        } else {
            header.format_version.max(REPLAY_FORMAT_VERSION_V2)
        };
        if window_start > 0
            && let Some(baseline_cp) = self
                .checkpoints
                .iter()
                .rev()
                .find(|cp| cp.tick <= window_start)
        {
            header.initial_world_hash = baseline_cp.world_hash;
            header.initial_layered_hash = baseline_cp.layered_hash;
        }

        let mut carried_source = InputSourceKind::default();
        let mut carried_actions: BTreeMap<ActionId, ActionValue> = BTreeMap::new();
        let mut window_frames = Vec::new();
        for frame in &self.frames {
            if frame.tick < window_start {
                carried_source = frame.active_source;
                for (action_id, value) in &frame.changed_actions {
                    carried_actions.insert(*action_id, value.without_edges());
                }
            } else if frame.tick <= window_end {
                window_frames.push(frame.clone());
            }
        }

        let mut frames = Vec::with_capacity(window_frames.len() + 1);
        if window_start > 0
            && (!carried_actions.is_empty() || carried_source != InputSourceKind::default())
        {
            if let Some(first) = window_frames.first_mut()
                && first.tick == window_start
            {
                for (action_id, value) in carried_actions {
                    first.changed_actions.entry(action_id).or_insert(value);
                }
            } else {
                frames.push(ReplayDeltaFrame {
                    tick: window_start,
                    active_source: carried_source,
                    changed_actions: carried_actions,
                });
            }
        }
        frames.extend(window_frames);

        let checkpoints: Vec<ReplayCheckpoint> = self
            .checkpoints
            .iter()
            .copied()
            .filter(|cp| cp.tick >= window_start && cp.tick <= window_end)
            .collect();

        let (final_world_hash, final_layered_hash) = if window_end == self.final_tick {
            (self.final_world_hash, self.final_layered_hash)
        } else if let Some(last_cp) = checkpoints.last() {
            (last_cp.world_hash, last_cp.layered_hash)
        } else {
            (header.initial_world_hash, header.initial_layered_hash)
        };

        Ok(Self {
            header,
            frames,
            checkpoints,
            final_tick: window_end,
            final_world_hash,
            final_layered_hash,
        })
    }

    pub fn slice_default_repro_window(&self, divergent_tick: u64) -> Result<Self, InputError> {
        self.slice_repro_window(
            divergent_tick,
            DEFAULT_REPRO_PRE_TICKS,
            DEFAULT_REPRO_POST_TICKS,
        )
    }

    #[must_use]
    pub fn extract_input_window(
        &self,
        start_tick: u64,
        end_tick: u64,
    ) -> Vec<ReplayInputWindowEntry> {
        if start_tick > end_tick {
            return Vec::new();
        }
        let mut entries = Vec::new();
        for frame in &self.frames {
            if frame.tick < start_tick || frame.tick > end_tick {
                continue;
            }
            for (&action_id, &value) in &frame.changed_actions {
                entries.push(ReplayInputWindowEntry {
                    tick: frame.tick,
                    active_source: frame.active_source,
                    action_id,
                    value: value.canonical(),
                });
            }
        }
        entries.sort_by_key(|entry| (entry.tick, entry.action_id));
        entries
    }

    #[must_use]
    pub fn extract_divergence_input_window(
        &self,
        divergent_tick: u64,
    ) -> Vec<ReplayInputWindowEntry> {
        let start_tick = divergent_tick.saturating_sub(DEFAULT_INPUT_WINDOW_PRE_TICKS);
        self.extract_input_window(start_tick, divergent_tick)
    }

    #[must_use]
    pub fn compute_stats(&self) -> ReplayStats {
        let total_ticks =
            if self.frames.is_empty() && self.checkpoints.is_empty() && self.final_tick == 0 {
                0
            } else {
                self.final_tick.saturating_add(1)
            };

        let mut total_nonzero_edge_changes: u64 = 0;
        let mut action_trigger_counts: BTreeMap<ActionId, u64> = BTreeMap::new();

        for frame in &self.frames {
            for (&action_id, &value) in &frame.changed_actions {
                let (is_nonzero_edge, is_trigger) = match value.canonical() {
                    ActionValue::Digital(state) => (
                        state.just_pressed || state.just_released,
                        state.just_pressed,
                    ),
                    ActionValue::Axis1D(v) => {
                        let active = canonical_f32(v) != 0.0;
                        (active, active)
                    }
                    ActionValue::Axis2D(v) => {
                        let active = canonical_f32(v.x) != 0.0 || canonical_f32(v.y) != 0.0;
                        (active, active)
                    }
                };

                if is_nonzero_edge {
                    total_nonzero_edge_changes = total_nonzero_edge_changes.saturating_add(1);
                }
                if is_trigger {
                    let count = action_trigger_counts.entry(action_id).or_insert(0);
                    *count = count.saturating_add(1);
                }
            }
        }

        ReplayStats {
            total_ticks,
            sparse_frame_count: self.frames.len(),
            checkpoint_count: self.checkpoints.len(),
            total_nonzero_edge_changes,
            action_trigger_counts,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReplayRecorder {
    header: ReplayHeader,
    frames: Vec<ReplayDeltaFrame>,
    checkpoints: Vec<ReplayCheckpoint>,
    last_recorded_tick: Option<u64>,
    last_checkpoint_tick: Option<u64>,
    last_source: InputSourceKind,
    carried_state: BTreeMap<ActionId, ActionValue>,
}

impl ReplayRecorder {
    #[must_use]
    pub fn new(header: ReplayHeader) -> Self {
        Self {
            header,
            frames: Vec::new(),
            checkpoints: Vec::new(),
            last_recorded_tick: None,
            last_checkpoint_tick: None,
            last_source: InputSourceKind::default(),
            carried_state: BTreeMap::new(),
        }
    }

    pub fn record_tick(&mut self, snapshot: &ActionSnapshot) -> Result<(), InputError> {
        if let Some(prev) = self.last_recorded_tick
            && snapshot.tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: snapshot.tick,
            });
        }
        self.last_recorded_tick = Some(snapshot.tick);

        let mut changed = BTreeMap::new();
        for (&id, val) in &snapshot.actions {
            let clean = val.canonical();
            let differs = match self.carried_state.get(&id) {
                Some(prev_val) => !prev_val.without_edges().bit_eq(&clean),
                None => true,
            };
            if differs {
                changed.insert(id, clean);
            }
        }
        for (&id, raw_prev) in &self.carried_state {
            if !snapshot.actions.contains_key(&id) {
                let prev_val = raw_prev.without_edges();
                let zeroed = match prev_val {
                    ActionValue::Digital(_) => ActionValue::Digital(DigitalState::default()),
                    ActionValue::Axis1D(_) => ActionValue::Axis1D(0.0),
                    ActionValue::Axis2D(_) => ActionValue::Axis2D(Vec2::ZERO),
                };
                if !prev_val.bit_eq(&zeroed) {
                    changed.insert(id, zeroed);
                }
            }
        }

        let source_changed = snapshot.active_source != self.last_source;
        if !changed.is_empty() || source_changed {
            self.frames.push(ReplayDeltaFrame {
                tick: snapshot.tick,
                active_source: snapshot.active_source,
                changed_actions: changed,
            });
            self.last_source = snapshot.active_source;
        }

        for (&id, val) in &snapshot.actions {
            let clean = val.canonical();
            if let Some(slot) = self.carried_state.get_mut(&id) {
                *slot = clean;
            } else {
                self.carried_state.insert(id, clean);
            }
        }
        if self.carried_state.len() > snapshot.actions.len() {
            self.carried_state
                .retain(|id, _| snapshot.actions.contains_key(id));
        }
        Ok(())
    }

    pub fn record_checkpoint(&mut self, tick: u64, world_hash: u64) -> Result<(), InputError> {
        if let Some(prev) = self.last_checkpoint_tick
            && tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: tick,
            });
        }
        self.last_checkpoint_tick = Some(tick);
        self.checkpoints
            .push(ReplayCheckpoint::legacy(tick, world_hash));
        Ok(())
    }

    pub fn record_layered_checkpoint(
        &mut self,
        tick: u64,
        layered_hash: LayeredWorldHash,
    ) -> Result<(), InputError> {
        if !layered_hash.verify_world_hash() {
            return Err(InputError::InvalidLayeredWorldHash { tick: Some(tick) });
        }
        if let Some(prev) = self.last_checkpoint_tick
            && tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: tick,
            });
        }
        self.last_checkpoint_tick = Some(tick);
        self.header.format_version = self.header.format_version.max(REPLAY_FORMAT_VERSION_V2);
        self.checkpoints
            .push(ReplayCheckpoint::layered(tick, layered_hash));
        Ok(())
    }

    #[must_use]
    pub fn recorded_frame_count(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints.len()
    }

    #[must_use]
    pub fn finish(self, final_tick: u64, final_world_hash: u64) -> ReplayFile {
        ReplayFile {
            header: self.header,
            frames: self.frames,
            checkpoints: self.checkpoints,
            final_tick,
            final_world_hash,
            final_layered_hash: None,
        }
    }

    pub fn finish_layered(
        mut self,
        final_tick: u64,
        final_layered_hash: LayeredWorldHash,
    ) -> Result<ReplayFile, InputError> {
        if !final_layered_hash.verify_world_hash() {
            return Err(InputError::InvalidLayeredWorldHash {
                tick: Some(final_tick),
            });
        }
        self.header.format_version = self.header.format_version.max(REPLAY_FORMAT_VERSION_V2);
        Ok(ReplayFile {
            header: self.header,
            frames: self.frames,
            checkpoints: self.checkpoints,
            final_tick,
            final_world_hash: fold_blake3_to_u64(&final_layered_hash.world_hash),
            final_layered_hash: Some(final_layered_hash),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplayTailExport {
    pub replay: ReplayFile,
    pub anchor_tick: u64,
    pub first_tick: u64,
    pub last_tick: u64,
    pub frame_count: usize,
    pub dropped_frames: u64,
    pub dropped_before_tick: u64,
}

#[derive(Debug, Clone)]
pub struct ReplayTailWindow {
    header: ReplayHeader,
    max_tail_ticks: usize,
    max_bytes: usize,
    anchor_checkpoint: Option<ReplayCheckpoint>,
    checkpoints: VecDeque<ReplayCheckpoint>,
    frames: VecDeque<ReplayDeltaFrame>,
    carried_window_start_source: InputSourceKind,
    carried_window_start_actions: BTreeMap<ActionId, ActionValue>,
    last_recorded_tick: Option<u64>,
    last_checkpoint_tick: Option<u64>,
    last_source: InputSourceKind,
    carried_state: BTreeMap<ActionId, ActionValue>,
    dropped_frames: u64,
    dropped_before_tick: u64,
    retained_frame_bytes: usize,
    retained_checkpoint_bytes: usize,
}

impl ReplayTailWindow {
    pub fn new(
        mut header: ReplayHeader,
        max_tail_ticks: usize,
        max_bytes: usize,
    ) -> Result<Self, InputError> {
        if max_tail_ticks == 0 || max_bytes == 0 {
            return Err(InputError::InvalidReplayHeader(
                "tail window limits must be positive",
            ));
        }
        header.format_version = if header.mod_fingerprint.is_some() {
            header.format_version.max(REPLAY_FORMAT_VERSION_V3)
        } else {
            header.format_version.max(REPLAY_FORMAT_VERSION_V2)
        };
        let initial_anchor = match header.initial_layered_hash {
            Some(layered) => {
                if !layered.verify_world_hash() {
                    return Err(InputError::InvalidLayeredWorldHash { tick: Some(0) });
                }
                ReplayCheckpoint::layered(0, layered)
            }
            None => ReplayCheckpoint::legacy(0, header.initial_world_hash),
        };
        Ok(Self {
            header,
            max_tail_ticks,
            max_bytes,
            anchor_checkpoint: Some(initial_anchor),
            checkpoints: VecDeque::new(),
            frames: VecDeque::new(),
            carried_window_start_source: InputSourceKind::default(),
            carried_window_start_actions: BTreeMap::new(),
            last_recorded_tick: None,
            last_checkpoint_tick: None,
            last_source: InputSourceKind::default(),
            carried_state: BTreeMap::new(),
            dropped_frames: 0,
            dropped_before_tick: 0,
            retained_frame_bytes: 0,
            retained_checkpoint_bytes: 0,
        })
    }

    pub fn record_tick(&mut self, snapshot: &ActionSnapshot) -> Result<(), InputError> {
        if let Some(prev) = self.last_recorded_tick
            && snapshot.tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: snapshot.tick,
            });
        }
        self.last_recorded_tick = Some(snapshot.tick);

        let mut changed = BTreeMap::new();
        for (&id, val) in &snapshot.actions {
            let clean = val.canonical();
            let differs = match self.carried_state.get(&id) {
                Some(prev_val) => !prev_val.without_edges().bit_eq(&clean),
                None => true,
            };
            if differs {
                changed.insert(id, clean);
            }
        }
        for (&id, raw_prev) in &self.carried_state {
            if !snapshot.actions.contains_key(&id) {
                let prev_val = raw_prev.without_edges();
                let zeroed = match prev_val {
                    ActionValue::Digital(_) => ActionValue::Digital(DigitalState::default()),
                    ActionValue::Axis1D(_) => ActionValue::Axis1D(0.0),
                    ActionValue::Axis2D(_) => ActionValue::Axis2D(Vec2::ZERO),
                };
                if !prev_val.bit_eq(&zeroed) {
                    changed.insert(id, zeroed);
                }
            }
        }

        let source_changed = snapshot.active_source != self.last_source;
        if !changed.is_empty() || source_changed {
            let frame = ReplayDeltaFrame {
                tick: snapshot.tick,
                active_source: snapshot.active_source,
                changed_actions: changed,
            };
            self.retained_frame_bytes = self
                .retained_frame_bytes
                .saturating_add(encoded_delta_frame_bytes(&frame));
            self.frames.push_back(frame);
            self.last_source = snapshot.active_source;
        }

        for (&id, val) in &snapshot.actions {
            let clean = val.canonical();
            if let Some(slot) = self.carried_state.get_mut(&id) {
                *slot = clean;
            } else {
                self.carried_state.insert(id, clean);
            }
        }
        if self.carried_state.len() > snapshot.actions.len() {
            self.carried_state
                .retain(|id, _| snapshot.actions.contains_key(id));
        }

        self.enforce_limits(snapshot.tick);
        Ok(())
    }

    pub fn record_checkpoint(&mut self, tick: u64, world_hash: u64) -> Result<(), InputError> {
        if let Some(prev) = self.last_checkpoint_tick
            && tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: tick,
            });
        }
        self.last_checkpoint_tick = Some(tick);
        let cp = ReplayCheckpoint::legacy(tick, world_hash);
        self.retained_checkpoint_bytes = self
            .retained_checkpoint_bytes
            .saturating_add(encoded_checkpoint_bytes(&cp, true));
        self.checkpoints.push_back(cp);
        let ref_tick = self.last_recorded_tick.unwrap_or(tick).max(tick);
        self.enforce_limits(ref_tick);
        Ok(())
    }

    pub fn record_layered_checkpoint(
        &mut self,
        tick: u64,
        layered_hash: LayeredWorldHash,
    ) -> Result<(), InputError> {
        if !layered_hash.verify_world_hash() {
            return Err(InputError::InvalidLayeredWorldHash { tick: Some(tick) });
        }
        if let Some(prev) = self.last_checkpoint_tick
            && tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: tick,
            });
        }
        self.last_checkpoint_tick = Some(tick);
        self.header.format_version = self.header.format_version.max(REPLAY_FORMAT_VERSION_V2);
        let cp = ReplayCheckpoint::layered(tick, layered_hash);
        self.retained_checkpoint_bytes = self
            .retained_checkpoint_bytes
            .saturating_add(encoded_checkpoint_bytes(&cp, true));
        self.checkpoints.push_back(cp);
        let ref_tick = self.last_recorded_tick.unwrap_or(tick).max(tick);
        self.enforce_limits(ref_tick);
        Ok(())
    }

    #[must_use]
    pub const fn max_tail_ticks(&self) -> usize {
        self.max_tail_ticks
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[must_use]
    pub fn retained_frame_count(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints.len()
    }

    #[must_use]
    pub const fn anchor_checkpoint(&self) -> Option<ReplayCheckpoint> {
        self.anchor_checkpoint
    }

    #[must_use]
    pub const fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    #[must_use]
    pub const fn dropped_before_tick(&self) -> u64 {
        self.dropped_before_tick
    }

    #[must_use]
    pub const fn last_recorded_tick(&self) -> Option<u64> {
        self.last_recorded_tick
    }

    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        self.estimated_export_bytes()
    }

    pub fn export_tail_replay(
        &self,
        final_tick: u64,
        final_world_hash: u64,
        final_layered_hash: Option<LayeredWorldHash>,
    ) -> Result<ReplayTailExport, InputError> {
        if let Some(layered) = final_layered_hash
            && !layered.verify_world_hash()
        {
            return Err(InputError::InvalidLayeredWorldHash {
                tick: Some(final_tick),
            });
        }

        let mut header = self.header.clone();
        header.format_version = if header.mod_fingerprint.is_some() {
            header.format_version.max(REPLAY_FORMAT_VERSION_V3)
        } else {
            header.format_version.max(REPLAY_FORMAT_VERSION_V2)
        };

        let anchor = self.anchor_checkpoint.unwrap_or_else(|| {
            header.initial_layered_hash.map_or_else(
                || ReplayCheckpoint::legacy(0, header.initial_world_hash),
                |layered| ReplayCheckpoint::layered(0, layered),
            )
        });
        header.initial_world_hash = anchor.world_hash;
        header.initial_layered_hash = anchor.layered_hash;

        let mut checkpoints = Vec::with_capacity(self.checkpoints.len() + 1);
        checkpoints.push(anchor);
        for cp in &self.checkpoints {
            if cp.tick > anchor.tick {
                checkpoints.push(*cp);
            }
        }

        let window_start = self
            .frames
            .front()
            .map_or(self.dropped_before_tick.max(anchor.tick), |f| f.tick);

        let mut frames = Vec::with_capacity(self.frames.len() + 1);
        let has_carried = self.dropped_frames > 0
            && (!self.carried_window_start_actions.is_empty()
                || self.carried_window_start_source != InputSourceKind::default());

        if has_carried {
            let mut carried_iter = self.frames.iter();
            if let Some(first) = carried_iter.next() {
                if first.tick == window_start {
                    let mut merged = first.clone();
                    for (action_id, value) in &self.carried_window_start_actions {
                        merged.changed_actions.entry(*action_id).or_insert(*value);
                    }
                    frames.push(merged);
                    frames.extend(carried_iter.cloned());
                } else {
                    frames.push(ReplayDeltaFrame {
                        tick: window_start,
                        active_source: self.carried_window_start_source,
                        changed_actions: self.carried_window_start_actions.clone(),
                    });
                    frames.push(first.clone());
                    frames.extend(carried_iter.cloned());
                }
            } else {
                frames.push(ReplayDeltaFrame {
                    tick: window_start,
                    active_source: self.carried_window_start_source,
                    changed_actions: self.carried_window_start_actions.clone(),
                });
            }
        } else {
            frames.extend(self.frames.iter().cloned());
        }

        let effective_final_tick = final_tick
            .max(self.last_recorded_tick.unwrap_or(0))
            .max(anchor.tick)
            .max(frames.last().map_or(0, |f| f.tick))
            .max(checkpoints.last().map_or(0, |c| c.tick));

        let resolved_final_world_hash = final_layered_hash.map_or(final_world_hash, |layered| {
            fold_blake3_to_u64(&layered.world_hash)
        });

        let first_tick = frames.first().map_or(anchor.tick, |f| f.tick);
        let frame_count = frames.len();
        let replay = ReplayFile {
            header,
            frames,
            checkpoints,
            final_tick: effective_final_tick,
            final_world_hash: resolved_final_world_hash,
            final_layered_hash,
        };

        Ok(ReplayTailExport {
            replay,
            anchor_tick: anchor.tick,
            first_tick,
            last_tick: effective_final_tick,
            frame_count,
            dropped_frames: self.dropped_frames,
            dropped_before_tick: self.dropped_before_tick,
        })
    }

    #[must_use]
    pub fn export_replay_file(&self) -> ReplayFile {
        let last_cp = self.checkpoints.back().copied().or(self.anchor_checkpoint);
        let final_tick = self
            .last_recorded_tick
            .unwrap_or_else(|| last_cp.map_or(0, |c| c.tick));
        let final_world_hash = last_cp.map_or(self.header.initial_world_hash, |c| c.world_hash);
        let final_layered_hash = last_cp
            .and_then(|c| c.layered_hash)
            .or(self.header.initial_layered_hash);
        self.export_tail_replay(final_tick, final_world_hash, final_layered_hash)
            .map(|out| out.replay)
            .unwrap_or_else(|_| ReplayFile {
                header: self.header.clone(),
                frames: Vec::new(),
                checkpoints: self.anchor_checkpoint.into_iter().collect(),
                final_tick,
                final_world_hash,
                final_layered_hash: None,
            })
    }

    fn enforce_limits(&mut self, current_tick: u64) {
        let span = (self.max_tail_ticks as u64).saturating_sub(1);
        let min_retained_tick = current_tick.saturating_sub(span);

        while self
            .frames
            .front()
            .is_some_and(|frame| frame.tick < min_retained_tick)
        {
            self.evict_oldest_frame();
        }

        self.advance_anchor_checkpoints(min_retained_tick);

        while !self.frames.is_empty() && self.estimated_export_bytes() > self.max_bytes {
            self.evict_oldest_frame();
            let ceiling = self
                .frames
                .front()
                .map_or(self.dropped_before_tick, |f| f.tick)
                .max(min_retained_tick);
            self.advance_anchor_checkpoints(ceiling);
        }

        while self.checkpoints.len() > 1 && self.estimated_export_bytes() > self.max_bytes {
            if let Some(cp) = self.checkpoints.pop_front() {
                self.retained_checkpoint_bytes = self
                    .retained_checkpoint_bytes
                    .saturating_sub(encoded_checkpoint_bytes(&cp, true));
                let frame_floor = self.frames.front().map_or(u64::MAX, |f| f.tick);
                if cp.tick <= frame_floor {
                    self.anchor_checkpoint = Some(cp);
                }
            }
        }
    }

    fn evict_oldest_frame(&mut self) {
        let Some(evicted) = self.frames.pop_front() else {
            return;
        };
        self.retained_frame_bytes = self
            .retained_frame_bytes
            .saturating_sub(encoded_delta_frame_bytes(&evicted));
        self.carried_window_start_source = evicted.active_source;
        for (action_id, value) in evicted.changed_actions {
            self.carried_window_start_actions
                .insert(action_id, value.without_edges());
        }
        self.dropped_frames = self.dropped_frames.saturating_add(1);
        self.dropped_before_tick = self.dropped_before_tick.max(evicted.tick.saturating_add(1));
    }

    fn advance_anchor_checkpoints(&mut self, min_retained_tick: u64) {
        let ceiling = match self.frames.front() {
            Some(first) => first
                .tick
                .min(min_retained_tick.max(self.dropped_before_tick)),
            None => min_retained_tick.max(self.dropped_before_tick),
        };
        while self
            .checkpoints
            .front()
            .is_some_and(|cp| cp.tick <= ceiling)
        {
            if let Some(cp) = self.checkpoints.pop_front() {
                self.retained_checkpoint_bytes = self
                    .retained_checkpoint_bytes
                    .saturating_sub(encoded_checkpoint_bytes(&cp, true));
                self.anchor_checkpoint = Some(cp);
            }
        }
    }

    fn estimated_export_bytes(&self) -> usize {
        let base_header = REPLAY_MAGIC.len()
            + 2
            + 8
            + 4
            + self.header.engine_version.len()
            + 4
            + self.header.map_id.len()
            + 4
            + 8
            + 8
            + 8
            + 8;
        let anchor_layered_bytes = self
            .anchor_checkpoint
            .and_then(|cp| cp.layered_hash)
            .or(self.header.initial_layered_hash)
            .map_or(1, |_| 1 + 32 * 7);
        let final_layered_bytes = 1 + 32 * 7;
        let mod_fingerprint_bytes = if let Some(fp) = &self.header.mod_fingerprint {
            fp.encoded_byte_len()
        } else if self.header.format_version >= REPLAY_FORMAT_VERSION_V3 {
            1
        } else {
            0
        };
        let anchor_cp_bytes = self
            .anchor_checkpoint
            .as_ref()
            .map_or(17, |cp| encoded_checkpoint_bytes(cp, true));
        let carried_bytes = if self.dropped_frames > 0
            && (!self.carried_window_start_actions.is_empty()
                || self.carried_window_start_source != InputSourceKind::default())
        {
            8 + 1
                + 4
                + self
                    .carried_window_start_actions
                    .values()
                    .map(|val| 4 + encoded_action_value_bytes(*val))
                    .sum::<usize>()
        } else {
            0
        };
        let framing_and_checksum = 4 + 4 + 8;

        base_header
            .saturating_add(anchor_layered_bytes)
            .saturating_add(final_layered_bytes)
            .saturating_add(mod_fingerprint_bytes)
            .saturating_add(anchor_cp_bytes)
            .saturating_add(self.retained_checkpoint_bytes)
            .saturating_add(self.retained_frame_bytes)
            .saturating_add(carried_bytes)
            .saturating_add(framing_and_checksum)
    }
}

fn encoded_action_value_bytes(val: ActionValue) -> usize {
    match val {
        ActionValue::Digital(_) => 2,
        ActionValue::Axis1D(_) => 5,
        ActionValue::Axis2D(_) => 9,
    }
}

fn encoded_delta_frame_bytes(frame: &ReplayDeltaFrame) -> usize {
    8 + 1
        + 4
        + frame
            .changed_actions
            .values()
            .map(|val| 4 + encoded_action_value_bytes(*val))
            .sum::<usize>()
}

fn encoded_checkpoint_bytes(cp: &ReplayCheckpoint, is_v2: bool) -> usize {
    let layered = if is_v2 {
        cp.layered_hash.map_or(1, |_| 1 + 32 * 7)
    } else {
        0
    };
    8 + 8 + layered
}

#[derive(Debug, Clone)]
pub struct ReplayPlayer {
    replay: ReplayFile,
    cursor: usize,
    active_source: InputSourceKind,
    current_actions: BTreeMap<ActionId, ActionValue>,
    checkpoint_map: BTreeMap<u64, ReplayCheckpoint>,
}

impl ReplayPlayer {
    #[must_use]
    pub fn new(replay: ReplayFile) -> Self {
        let mut checkpoint_map = BTreeMap::new();
        for cp in &replay.checkpoints {
            checkpoint_map.insert(cp.tick, *cp);
        }
        Self {
            replay,
            cursor: 0,
            active_source: InputSourceKind::default(),
            current_actions: BTreeMap::new(),
            checkpoint_map,
        }
    }

    pub fn new_checked(
        replay: ReplayFile,
        current_mods: Option<&ReplayModStackFingerprint>,
        policy: ReplayModMismatchPolicy,
    ) -> Result<(Self, ReplayModMismatchReport), InputError> {
        let report = replay.check_mod_compatibility(current_mods, policy)?;
        Ok((Self::new(replay), report))
    }

    pub fn check_mod_compatibility(
        &self,
        current: Option<&ReplayModStackFingerprint>,
        policy: ReplayModMismatchPolicy,
    ) -> Result<ReplayModMismatchReport, InputError> {
        self.replay.check_mod_compatibility(current, policy)
    }

    #[must_use]
    pub fn header(&self) -> &ReplayHeader {
        &self.replay.header
    }

    #[must_use]
    pub fn replay(&self) -> &ReplayFile {
        &self.replay
    }

    #[must_use]
    pub fn checkpoints(&self) -> &[ReplayCheckpoint] {
        &self.replay.checkpoints
    }

    #[must_use]
    pub fn checkpoint_at(&self, tick: u64) -> Option<&ReplayCheckpoint> {
        self.checkpoint_map.get(&tick)
    }

    pub fn divergence_tracker(&self) -> Result<ReplayDivergenceTracker, InputError> {
        ReplayDivergenceTracker::from_replay(&self.replay)
    }

    pub fn verify_checkpoint(
        &self,
        tick: u64,
        actual_world_hash: u64,
    ) -> Result<Option<()>, InputError> {
        let Some(cp) = self.checkpoint_map.get(&tick) else {
            return Ok(None);
        };
        if actual_world_hash == cp.world_hash {
            Ok(Some(()))
        } else {
            Err(InputError::ChecksumMismatch {
                expected: cp.world_hash,
                actual: actual_world_hash,
            })
        }
    }

    pub fn verify_layered_checkpoint(
        &self,
        tick: u64,
        actual: &LayeredWorldHash,
    ) -> Result<Option<()>, InputError> {
        if !actual.verify_world_hash() {
            return Err(InputError::InvalidLayeredWorldHash { tick: Some(tick) });
        }
        let Some(cp) = self.checkpoint_map.get(&tick) else {
            return Ok(None);
        };
        if let Some(expected) = cp.layered_hash {
            if expected == *actual {
                Ok(Some(()))
            } else {
                let divergent_layers = expected
                    .diff_layers(actual)
                    .into_iter()
                    .map(|d| d.layer)
                    .collect();
                Err(InputError::LayeredCheckpointMismatch {
                    tick,
                    expected: Box::new(expected),
                    actual: Box::new(*actual),
                    divergent_layers,
                })
            }
        } else {
            self.verify_checkpoint(tick, fold_blake3_to_u64(&actual.world_hash))
        }
    }

    pub fn verify_final(&self, actual_final_hash: u64) -> Result<(), InputError> {
        if actual_final_hash == self.replay.final_world_hash {
            Ok(())
        } else {
            Err(InputError::ChecksumMismatch {
                expected: self.replay.final_world_hash,
                actual: actual_final_hash,
            })
        }
    }

    pub fn verify_final_layered(&self, actual: &LayeredWorldHash) -> Result<(), InputError> {
        if !actual.verify_world_hash() {
            return Err(InputError::InvalidLayeredWorldHash {
                tick: Some(self.replay.final_tick),
            });
        }
        if let Some(expected) = self.replay.final_layered_hash {
            if expected == *actual {
                Ok(())
            } else {
                let divergent_layers = expected
                    .diff_layers(actual)
                    .into_iter()
                    .map(|d| d.layer)
                    .collect();
                Err(InputError::LayeredCheckpointMismatch {
                    tick: self.replay.final_tick,
                    expected: Box::new(expected),
                    actual: Box::new(*actual),
                    divergent_layers,
                })
            }
        } else {
            self.verify_final(fold_blake3_to_u64(&actual.world_hash))
        }
    }
}

impl ReplayPlayer {
    pub fn sample_tick_into(&mut self, tick: u64, out: &mut ActionSnapshot) {
        self.advance_to_tick(tick);
        out.tick = tick;
        out.active_source = self.active_source;
        for (&id, &val) in &self.current_actions {
            if let Some(slot) = out.actions.get_mut(&id) {
                *slot = val;
            } else {
                out.actions.insert(id, val);
            }
        }
        if out.actions.len() > self.current_actions.len() {
            let current = &self.current_actions;
            out.actions.retain(|id, _| current.contains_key(id));
        }
    }

    fn advance_to_tick(&mut self, tick: u64) {
        for val in self.current_actions.values_mut() {
            *val = val.without_edges();
        }

        while let Some(frame) = self.replay.frames.get(self.cursor) {
            if frame.tick > tick {
                break;
            }
            self.active_source = frame.active_source;
            if frame.tick < tick {
                for (&id, val) in &frame.changed_actions {
                    let clean = val.without_edges();
                    if let Some(slot) = self.current_actions.get_mut(&id) {
                        *slot = clean;
                    } else {
                        self.current_actions.insert(id, clean);
                    }
                }
            } else {
                for (&id, val) in &frame.changed_actions {
                    let clean = val.canonical();
                    if let Some(slot) = self.current_actions.get_mut(&id) {
                        *slot = clean;
                    } else {
                        self.current_actions.insert(id, clean);
                    }
                }
            }
            self.cursor += 1;
        }
    }
}

impl InputSource for ReplayPlayer {
    fn sample_tick(&mut self, tick: u64) -> ActionSnapshot {
        self.advance_to_tick(tick);
        ActionSnapshot {
            tick,
            active_source: self.active_source,
            actions: self.current_actions.clone(),
        }
    }
}

fn validate_monotonic_checkpoints(checkpoints: &[ReplayCheckpoint]) -> Result<(), InputError> {
    let mut prev_tick: Option<u64> = None;
    for cp in checkpoints {
        if let Some(prev) = prev_tick
            && cp.tick <= prev
        {
            return Err(InputError::NonMonotonicTick {
                previous: prev,
                current: cp.tick,
            });
        }
        prev_tick = Some(cp.tick);
    }
    Ok(())
}

fn compare_checkpoints(
    lo_tick: u64,
    checkpoint_index: usize,
    expected: &ReplayCheckpoint,
    actual: &ReplayCheckpoint,
) -> Option<DivergenceBracket> {
    if let (Some(exp_layered), Some(act_layered)) = (expected.layered_hash, actual.layered_hash) {
        if exp_layered == act_layered {
            return None;
        }
        let layer_diffs = exp_layered.diff_layers(&act_layered);
        let divergent_layers = layer_diffs.iter().map(|d| d.layer).collect();
        return Some(DivergenceBracket {
            lo_tick,
            hi_tick: expected.tick,
            checkpoint_index,
            expected_world_hash: expected.world_hash,
            actual_world_hash: actual.world_hash,
            expected_layered: Some(exp_layered),
            actual_layered: Some(act_layered),
            divergent_layers,
            layer_diffs,
        });
    }

    if expected.world_hash == actual.world_hash {
        None
    } else {
        Some(DivergenceBracket {
            lo_tick,
            hi_tick: expected.tick,
            checkpoint_index,
            expected_world_hash: expected.world_hash,
            actual_world_hash: actual.world_hash,
            expected_layered: expected.layered_hash,
            actual_layered: actual.layered_hash,
            divergent_layers: Vec::new(),
            layer_diffs: Vec::new(),
        })
    }
}

fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_f32(out: &mut Vec<u8>, v: f32) {
    out.extend_from_slice(&canonical_f32(v).to_bits().to_le_bytes());
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    write_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn write_opt_layered_hash(out: &mut Vec<u8>, hash: Option<&LayeredWorldHash>) {
    match hash {
        None => out.push(0),
        Some(layered) => {
            out.push(1);
            out.extend_from_slice(&layered.ecs_hash);
            out.extend_from_slice(&layered.physics_hash);
            out.extend_from_slice(&layered.nav_hash);
            out.extend_from_slice(&layered.input_hash);
            out.extend_from_slice(&layered.rng_clock_hash);
            out.extend_from_slice(&layered.animation_hash);
            out.extend_from_slice(&layered.world_hash);
        }
    }
}

fn write_opt_mod_fingerprint(out: &mut Vec<u8>, fingerprint: Option<&ReplayModStackFingerprint>) {
    match fingerprint {
        None => out.push(0),
        Some(fp) => {
            out.push(1);
            write_u32(out, fp.schema_version);
            out.extend_from_slice(&fp.vfs_snapshot_blake3);
            write_u32(out, fp.active_mods.len() as u32);
            for entry in &fp.active_mods {
                write_str(out, &entry.mod_id);
                write_str(out, &entry.version);
                out.extend_from_slice(&entry.manifest_sha256);
            }
        }
    }
}

fn write_action_value(out: &mut Vec<u8>, val: ActionValue) {
    match val.canonical() {
        ActionValue::Digital(d) => {
            out.push(0);
            let bits = u8::from(d.pressed)
                | (u8::from(d.just_pressed) << 1)
                | (u8::from(d.just_released) << 2);
            out.push(bits);
        }
        ActionValue::Axis1D(v) => {
            out.push(1);
            write_f32(out, v);
        }
        ActionValue::Axis2D(v) => {
            out.push(2);
            write_f32(out, v.x);
            write_f32(out, v.y);
        }
    }
}

struct ByteReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], InputError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(InputError::UnexpectedEof)?;
        if end > self.bytes.len() {
            return Err(InputError::UnexpectedEof);
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, InputError> {
        let b = self.read_exact(1)?;
        Ok(b[0])
    }

    fn read_u16(&mut self) -> Result<u16, InputError> {
        let b = self.read_exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, InputError> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, InputError> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f32(&mut self) -> Result<f32, InputError> {
        let bits = self.read_u32()?;
        Ok(canonical_f32(f32::from_bits(bits)))
    }

    fn read_hash_32(&mut self) -> Result<[u8; 32], InputError> {
        let slice = self.read_exact(32)?;
        let mut out = [0_u8; 32];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_opt_layered_hash(
        &mut self,
        tick: Option<u64>,
    ) -> Result<Option<LayeredWorldHash>, InputError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => {
                let ecs_hash = self.read_hash_32()?;
                let physics_hash = self.read_hash_32()?;
                let nav_hash = self.read_hash_32()?;
                let input_hash = self.read_hash_32()?;
                let rng_clock_hash = self.read_hash_32()?;
                let animation_hash = self.read_hash_32()?;
                let world_hash = self.read_hash_32()?;
                let layered = LayeredWorldHash {
                    ecs_hash,
                    physics_hash,
                    nav_hash,
                    input_hash,
                    rng_clock_hash,
                    animation_hash,
                    world_hash,
                };
                if !layered.verify_world_hash() {
                    return Err(InputError::InvalidLayeredWorldHash { tick });
                }
                Ok(Some(layered))
            }
            _ => Err(InputError::InvalidReplayHeader(
                "invalid layered hash presence flag",
            )),
        }
    }

    fn read_opt_mod_fingerprint(
        &mut self,
    ) -> Result<Option<ReplayModStackFingerprint>, InputError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => {
                let schema_version = self.read_u32()?;
                let vfs_snapshot_blake3 = self.read_hash_32()?;
                let mod_count = self.read_u32()? as usize;
                if mod_count > REPLAY_MAX_ACTIVE_MODS {
                    return Err(InputError::InvalidModFingerprint(format!(
                        "active_mods count {mod_count} exceeds REPLAY_MAX_ACTIVE_MODS ({REPLAY_MAX_ACTIVE_MODS})"
                    )));
                }
                let mut active_mods = Vec::with_capacity(mod_count);
                for _ in 0..mod_count {
                    let mod_id = self.read_string()?;
                    let version = self.read_string()?;
                    let manifest_sha256 = self.read_hash_32()?;
                    active_mods.push(ReplayModEntryFingerprint {
                        mod_id,
                        version,
                        manifest_sha256,
                    });
                }
                let fingerprint = ReplayModStackFingerprint {
                    schema_version,
                    active_mods,
                    vfs_snapshot_blake3,
                };
                fingerprint.validate()?;
                Ok(Some(fingerprint))
            }
            _ => Err(InputError::InvalidReplayHeader(
                "invalid mod fingerprint presence flag",
            )),
        }
    }

    fn read_string(&mut self) -> Result<String, InputError> {
        let len = self.read_u32()? as usize;
        let slice = self.read_exact(len)?;
        std::str::from_utf8(slice)
            .map(ToOwned::to_owned)
            .map_err(|_| InputError::InvalidUtf8)
    }

    fn read_action_value(&mut self) -> Result<ActionValue, InputError> {
        let tag = self.read_u8()?;
        match tag {
            0 => {
                let bits = self.read_u8()?;
                Ok(ActionValue::Digital(DigitalState {
                    pressed: (bits & 1) != 0,
                    just_pressed: (bits & 2) != 0,
                    just_released: (bits & 4) != 0,
                }))
            }
            1 => Ok(ActionValue::Axis1D(self.read_f32()?)),
            2 => {
                let x = self.read_f32()?;
                let y = self.read_f32()?;
                Ok(ActionValue::Axis2D(Vec2::new(x, y)))
            }
            _ => Err(InputError::InvalidReplayHeader("unknown action value tag")),
        }
    }
}
