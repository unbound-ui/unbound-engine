//! Sparse deterministic `.replay` binary codec, 6-layer `LayeredWorldHash` checkpoints,
//! divergence bracket localization primitives, recorder, and `InputSource` player.

use std::collections::BTreeMap;

use unbound_engine_core::{DeterministicHasher, HashLayer, LayerHashDiff, LayeredWorldHash, Vec2};

use crate::error::InputError;
use crate::queue::InputSource;
use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, canonical_f32,
};

/// 8-byte magic header for `.replay` files.
pub const REPLAY_MAGIC: &[u8; 8] = b"UBRPLY01";

/// Legacy v1 binary format version (64-bit `u64` world-hash checkpoints only).
pub const REPLAY_FORMAT_VERSION_V1: u16 = 1;

/// Current v2 binary format version supporting 6-layer `BLAKE3` `LayeredWorldHash` checkpoints.
pub const REPLAY_FORMAT_VERSION_V2: u16 = 2;

/// Default binary format version written by newly created `ReplayHeader`s.
pub const REPLAY_FORMAT_VERSION: u16 = REPLAY_FORMAT_VERSION_V2;

/// Default number of ticks retained before the divergent tick when slicing a repro window.
pub const DEFAULT_REPRO_PRE_TICKS: u64 = 60;

/// Default number of ticks retained after the divergent tick when slicing a repro window.
pub const DEFAULT_REPRO_POST_TICKS: u64 = 10;

/// Default number of ticks extracted before the divergent tick for input window diagnostics.
pub const DEFAULT_INPUT_WINDOW_PRE_TICKS: u64 = 5;

/// Derives a deterministic 64-bit summary from a 32-byte `BLAKE3` digest.
#[must_use]
pub const fn fold_blake3_to_u64(hash: &[u8; 32]) -> u64 {
    u64::from_le_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ])
}

/// Metadata stored at the head of every `.replay` file.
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
}

impl ReplayHeader {
    /// Creates a replay header with the given deterministic parameters.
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
        }
    }

    /// Creates a v2 replay header initialized with a 6-layer `LayeredWorldHash`.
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
        }
    }

    /// Attaches an initial 6-layer `LayeredWorldHash` to this header and upgrades to v2.
    #[must_use]
    pub fn with_initial_layered_hash(mut self, layered_hash: LayeredWorldHash) -> Self {
        self.format_version = REPLAY_FORMAT_VERSION_V2;
        self.initial_world_hash = fold_blake3_to_u64(&layered_hash.world_hash);
        self.initial_layered_hash = Some(layered_hash);
        self
    }
}

/// Sparse input delta recorded only on ticks where input state or edges changed.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayDeltaFrame {
    pub tick: u64,
    pub active_source: InputSourceKind,
    pub changed_actions: BTreeMap<ActionId, ActionValue>,
}

/// Periodic deterministic world state hash checkpoint for divergence detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayCheckpoint {
    pub tick: u64,
    pub world_hash: u64,
    pub layered_hash: Option<LayeredWorldHash>,
}

impl ReplayCheckpoint {
    /// Creates a legacy 64-bit world-hash checkpoint without layered sub-hashes.
    #[must_use]
    pub const fn legacy(tick: u64, world_hash: u64) -> Self {
        Self {
            tick,
            world_hash,
            layered_hash: None,
        }
    }

    /// Creates a 6-layer `LayeredWorldHash` checkpoint and derives its 64-bit summary hash.
    #[must_use]
    pub const fn layered(tick: u64, layered_hash: LayeredWorldHash) -> Self {
        Self {
            tick,
            world_hash: fold_blake3_to_u64(&layered_hash.world_hash),
            layered_hash: Some(layered_hash),
        }
    }

    /// Creates a checkpoint carrying both an explicit 64-bit world hash and a 6-layer hash.
    #[must_use]
    pub const fn with_both(tick: u64, world_hash: u64, layered_hash: LayeredWorldHash) -> Self {
        Self {
            tick,
            world_hash,
            layered_hash: Some(layered_hash),
        }
    }
}

/// First divergent checkpoint bracket `[lo_tick, hi_tick]` and divergent layer breakdown.
///
/// The first divergence occurred after `lo_tick` (the last matching checkpoint tick, or `0`
/// if the earliest compared checkpoint already diverged) and at or before `hi_tick`.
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
    /// Returns the first divergent subsystem layer in canonical `HashLayer::ALL` order.
    #[must_use]
    pub fn first_divergent_layer(&self) -> Option<HashLayer> {
        self.divergent_layers.first().copied()
    }

    /// Returns the `[lo_tick, hi_tick]` bracket tuple.
    #[must_use]
    pub const fn bracket(&self) -> (u64, u64) {
        (self.lo_tick, self.hi_tick)
    }

    /// Returns the width of the bracket (`hi_tick - lo_tick`).
    #[must_use]
    pub const fn tick_span(&self) -> u64 {
        self.hi_tick.saturating_sub(self.lo_tick)
    }
}

/// Exact first divergent tick and layer diff returned by [`bisect_divergent_tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactTickDivergence {
    pub tick: u64,
    pub expected: LayeredWorldHash,
    pub actual: LayeredWorldHash,
    pub divergent_layers: Vec<HashLayer>,
    pub layer_diffs: Vec<LayerHashDiff>,
}

impl ExactTickDivergence {
    /// Returns the first divergent subsystem layer in canonical `HashLayer::ALL` order.
    #[must_use]
    pub fn first_divergent_layer(&self) -> Option<HashLayer> {
        self.divergent_layers.first().copied()
    }
}

/// Compares a reference checkpoint sequence against an actual checkpoint sequence and locates
/// the earliest divergent bracket `[lo_tick, hi_tick]` along with all mismatched `HashLayer`s.
///
/// Both sequences must be sorted in strictly ascending tick order. Only overlapping ticks are
/// compared, allowing sparse live probes to be checked against a full recording.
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

/// Binary-searches `[lo_tick, hi_tick]` to pinpoint the exact earliest tick where `evaluate_tick`
/// observes a mismatch between `(expected, actual)` layered world hashes.
///
/// Assumes monotonic divergence (once state diverges at `T*`, all ticks `>= T*` remain diverged).
/// Performs at most `ceil(log2(hi_tick - lo_tick + 1))` evaluations.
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

/// Streaming divergence tracker comparing live replay hashes against recorded checkpoints.
///
/// Feed each live checkpoint tick via [`observe_layered`](Self::observe_layered) or
/// [`observe_legacy`](Self::observe_legacy). The tracker tracks the last matching checkpoint tick
/// and latches the first [`DivergenceBracket`] as soon as any layer or world hash diverges.
#[derive(Debug, Clone)]
pub struct ReplayDivergenceTracker {
    expected_by_tick: BTreeMap<u64, (usize, ReplayCheckpoint)>,
    last_matched_tick: u64,
    last_observed_tick: Option<u64>,
    first_divergence: Option<DivergenceBracket>,
}

impl ReplayDivergenceTracker {
    /// Creates a streaming tracker from a slice of reference checkpoints.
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

    /// Creates a streaming tracker from a decoded [`ReplayFile`].
    pub fn from_replay(replay: &ReplayFile) -> Result<Self, InputError> {
        Self::new(&replay.checkpoints)
    }

    /// Observes a live 6-layer `LayeredWorldHash` at `tick` and returns the latched
    /// [`DivergenceBracket`] if divergence has occurred.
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

    /// Observes a live 64-bit world hash at `tick` and returns the latched [`DivergenceBracket`]
    /// if divergence has occurred.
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

    /// Returns the first detected divergence bracket, if any.
    #[must_use]
    pub fn first_divergence(&self) -> Option<&DivergenceBracket> {
        self.first_divergence.as_ref()
    }

    /// Returns the last checkpoint tick that matched the reference stream (`0` if none yet).
    #[must_use]
    pub const fn last_matched_tick(&self) -> u64 {
        self.last_matched_tick
    }

    /// Returns `true` if a divergence has been observed.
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

/// Single deterministic input change entry extracted from a replay tick window.
///
/// Entries are canonically ordered by ascending `(tick, action_id)` and use bit-exact
/// canonical float comparison so repeated extractions are strictly identical.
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

/// Deterministic summary statistics extracted from a [`ReplayFile`] for QA auditing and analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayStats {
    /// Total simulated tick count covered by this replay (`final_tick + 1` for non-empty replays,
    /// `0` for an empty replay at tick 0 with no frames or checkpoints).
    pub total_ticks: u64,
    /// Number of sparse delta frames recorded in the replay.
    pub sparse_frame_count: usize,
    /// Number of periodic world-hash checkpoints recorded in the replay.
    pub checkpoint_count: usize,
    /// Total number of non-zero action changes or digital edge transitions across all frames.
    pub total_nonzero_edge_changes: u64,
    /// Per-action trigger count in deterministic `ActionId` order.
    pub action_trigger_counts: BTreeMap<ActionId, u64>,
}

impl ReplayStats {
    /// Returns the recorded trigger count for `action`, or `0` if it was never triggered.
    #[must_use]
    pub fn trigger_count(&self, action: ActionId) -> u64 {
        self.action_trigger_counts
            .get(&action)
            .copied()
            .unwrap_or(0)
    }
}

/// Complete sparse `.replay` recording with header, delta frames, and world-hash checkpoints.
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
    /// Encodes this `.replay` file into a cross-platform little-endian byte vector with checksum.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(REPLAY_MAGIC);
        write_u16(&mut buf, self.header.format_version);
        write_u64(&mut buf, self.header.seed);
        write_str(&mut buf, &self.header.engine_version);
        write_str(&mut buf, &self.header.map_id);
        write_u32(&mut buf, self.header.tick_hz);
        write_u64(&mut buf, self.header.initial_world_hash);
        write_u64(&mut buf, self.header.checkpoint_interval_ticks);
        write_u64(&mut buf, self.final_tick);
        write_u64(&mut buf, self.final_world_hash);

        let is_v2 = self.header.format_version >= REPLAY_FORMAT_VERSION_V2;
        if is_v2 {
            write_opt_layered_hash(&mut buf, self.header.initial_layered_hash.as_ref());
            write_opt_layered_hash(&mut buf, self.final_layered_hash.as_ref());
        }

        write_u32(&mut buf, self.frames.len() as u32);
        for frame in &self.frames {
            write_u64(&mut buf, frame.tick);
            buf.push(frame.active_source.to_u8());
            write_u32(&mut buf, frame.changed_actions.len() as u32);
            for (action_id, value) in &frame.changed_actions {
                write_u32(&mut buf, action_id.0);
                write_action_value(&mut buf, *value);
            }
        }

        write_u32(&mut buf, self.checkpoints.len() as u32);
        for cp in &self.checkpoints {
            write_u64(&mut buf, cp.tick);
            write_u64(&mut buf, cp.world_hash);
            if is_v2 {
                write_opt_layered_hash(&mut buf, cp.layered_hash.as_ref());
            }
        }

        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&buf);
        let checksum = hasher.finish();
        write_u64(&mut buf, checksum);
        buf
    }

    /// Decodes and integrity-checks a `.replay` byte stream (v1 or v2) produced by `to_bytes`.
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
        if format_version != REPLAY_FORMAT_VERSION_V1 && format_version != REPLAY_FORMAT_VERSION_V2
        {
            return Err(InputError::UnsupportedReplayVersion {
                found: format_version,
                expected: REPLAY_FORMAT_VERSION,
            });
        }
        let is_v2 = format_version >= REPLAY_FORMAT_VERSION_V2;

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
            },
            frames,
            checkpoints,
            final_tick,
            final_world_hash,
            final_layered_hash,
        })
    }

    /// Locates the first divergent checkpoint bracket between this recording and `actual`.
    pub fn locate_divergence_against(
        &self,
        actual: &[ReplayCheckpoint],
    ) -> Result<Option<DivergenceBracket>, InputError> {
        locate_divergence_bracket(&self.checkpoints, actual)
    }

    /// Locates the first divergent checkpoint bracket between two recorded `ReplayFile`s.
    pub fn locate_divergence_files(
        &self,
        other: &Self,
    ) -> Result<Option<DivergenceBracket>, InputError> {
        locate_divergence_bracket(&self.checkpoints, &other.checkpoints)
    }

    /// Slices a minimal reproducible `.replay` window `[T* - pre_ticks, T* + post_ticks]`
    /// clamped to `[0, self.final_tick]`.
    ///
    /// Preserves the baseline checkpoint (or initial world hash) at or before the window start,
    /// reconstructs carried input state at the window start tick, and retains only the sparse
    /// delta frames and checkpoints within the clamped window as a standard v2 `.replay`.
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
        header.format_version = REPLAY_FORMAT_VERSION_V2;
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

    /// Slices a minimal reproducible `.replay` window using the default `[T* - 60, T* + 10]`
    /// tick range.
    pub fn slice_default_repro_window(&self, divergent_tick: u64) -> Result<Self, InputError> {
        self.slice_repro_window(
            divergent_tick,
            DEFAULT_REPRO_PRE_TICKS,
            DEFAULT_REPRO_POST_TICKS,
        )
    }

    /// Extracts all recorded input delta entries within `[start_tick, end_tick]`, sorted in
    /// stable ascending `(tick, action_id)` order.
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

    /// Extracts the default `[T* - 5, T*]` input event window leading up to `divergent_tick`.
    #[must_use]
    pub fn extract_divergence_input_window(
        &self,
        divergent_tick: u64,
    ) -> Vec<ReplayInputWindowEntry> {
        let start_tick = divergent_tick.saturating_sub(DEFAULT_INPUT_WINDOW_PRE_TICKS);
        self.extract_input_window(start_tick, divergent_tick)
    }

    /// Computes a deterministic [`ReplayStats`] summary over ticks, sparse frames, checkpoints,
    /// non-zero edge changes, and per-action trigger counts.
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

/// Records sparse input delta frames and periodic world-hash checkpoints during a simulation run.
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
    /// Starts a new sparse `.replay` recording with the provided header.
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

    /// Records a tick's `ActionSnapshot`, emitting a delta frame only when state or edges changed.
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

        // Compute the implicit baseline for this tick: previous carried state with edges cleared.
        let mut expected = BTreeMap::new();
        for (id, val) in &self.carried_state {
            expected.insert(*id, val.without_edges());
        }

        let mut changed = BTreeMap::new();
        for (id, val) in &snapshot.actions {
            let clean = val.canonical();
            let differs = match expected.get(id) {
                Some(prev_val) => !prev_val.bit_eq(&clean),
                None => true,
            };
            if differs {
                changed.insert(*id, clean);
            }
        }
        for (id, prev_val) in &expected {
            if !snapshot.actions.contains_key(id) {
                let zeroed = match prev_val {
                    ActionValue::Digital(_) => ActionValue::Digital(DigitalState::default()),
                    ActionValue::Axis1D(_) => ActionValue::Axis1D(0.0),
                    ActionValue::Axis2D(_) => ActionValue::Axis2D(Vec2::ZERO),
                };
                if !prev_val.bit_eq(&zeroed) {
                    changed.insert(*id, zeroed);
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

        self.carried_state.clear();
        for (id, val) in &snapshot.actions {
            self.carried_state.insert(*id, val.canonical());
        }
        Ok(())
    }

    /// Records a periodic 64-bit deterministic world state hash checkpoint.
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

    /// Records a periodic 6-layer `LayeredWorldHash` checkpoint after verifying its integrity.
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
        self.header.format_version = REPLAY_FORMAT_VERSION_V2;
        self.checkpoints
            .push(ReplayCheckpoint::layered(tick, layered_hash));
        Ok(())
    }

    /// Returns the number of sparse delta frames recorded so far.
    #[must_use]
    pub fn recorded_frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Returns the number of checkpoints recorded so far.
    #[must_use]
    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints.len()
    }

    /// Finalizes the recording into a `ReplayFile` using a 64-bit final world hash.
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

    /// Finalizes the recording into a v2 `ReplayFile` carrying a 6-layer final `LayeredWorldHash`.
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
        self.header.format_version = REPLAY_FORMAT_VERSION_V2;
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

/// Deterministic `InputSource` that reconstructs per-tick `ActionSnapshot`s from a `ReplayFile`.
#[derive(Debug, Clone)]
pub struct ReplayPlayer {
    replay: ReplayFile,
    cursor: usize,
    active_source: InputSourceKind,
    current_actions: BTreeMap<ActionId, ActionValue>,
    checkpoint_map: BTreeMap<u64, ReplayCheckpoint>,
}

impl ReplayPlayer {
    /// Creates a new player from a decoded `ReplayFile`.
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

    /// Returns the replay file header.
    #[must_use]
    pub fn header(&self) -> &ReplayHeader {
        &self.replay.header
    }

    /// Returns the underlying `ReplayFile`.
    #[must_use]
    pub fn replay(&self) -> &ReplayFile {
        &self.replay
    }

    /// Returns all recorded checkpoints in monotonic tick order.
    #[must_use]
    pub fn checkpoints(&self) -> &[ReplayCheckpoint] {
        &self.replay.checkpoints
    }

    /// Returns the recorded checkpoint at `tick`, if one exists.
    #[must_use]
    pub fn checkpoint_at(&self, tick: u64) -> Option<&ReplayCheckpoint> {
        self.checkpoint_map.get(&tick)
    }

    /// Creates a streaming [`ReplayDivergenceTracker`] initialized from this replay's checkpoints.
    pub fn divergence_tracker(&self) -> Result<ReplayDivergenceTracker, InputError> {
        ReplayDivergenceTracker::from_replay(&self.replay)
    }

    /// Verifies an actual 64-bit world hash against the recorded checkpoint at `tick`.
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

    /// Verifies an actual 6-layer `LayeredWorldHash` against the recorded checkpoint at `tick`.
    ///
    /// Falls back to comparing the folded 64-bit world hash if the checkpoint is legacy v1.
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

    /// Verifies the final simulation 64-bit world hash against `replay.final_world_hash`.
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

    /// Verifies the final 6-layer `LayeredWorldHash` against `replay.final_layered_hash`.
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

impl InputSource for ReplayPlayer {
    fn sample_tick(&mut self, tick: u64) -> ActionSnapshot {
        // Clear transient digital edges from the previous tick before applying delta updates.
        for val in self.current_actions.values_mut() {
            *val = val.without_edges();
        }

        while let Some(frame) = self.replay.frames.get(self.cursor) {
            if frame.tick > tick {
                break;
            }
            self.active_source = frame.active_source;
            if frame.tick < tick {
                for (id, val) in &frame.changed_actions {
                    self.current_actions.insert(*id, val.without_edges());
                }
            } else {
                for (id, val) in &frame.changed_actions {
                    self.current_actions.insert(*id, val.canonical());
                }
            }
            self.cursor += 1;
        }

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
