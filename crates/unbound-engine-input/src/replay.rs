//! Sparse deterministic `.replay` binary codec, recorder, and `InputSource` player.

use std::collections::BTreeMap;

use unbound_engine_core::{DeterministicHasher, Vec2};

use crate::error::InputError;
use crate::queue::InputSource;
use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, canonical_f32,
};

/// 8-byte magic header for `.replay` files.
pub const REPLAY_MAGIC: &[u8; 8] = b"UBRPLY01";

/// Current binary format version for `.replay` files.
pub const REPLAY_FORMAT_VERSION: u16 = 1;

/// Metadata stored at the head of every `.replay` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayHeader {
    pub format_version: u16,
    pub seed: u64,
    pub engine_version: String,
    pub map_id: String,
    pub tick_hz: u32,
    pub initial_world_hash: u64,
    pub checkpoint_interval_ticks: u64,
}

impl ReplayHeader {
    /// Creates a v1 replay header with the given deterministic parameters.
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
            checkpoint_interval_ticks,
        }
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
}

/// Complete sparse `.replay` recording with header, delta frames, and world-hash checkpoints.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayFile {
    pub header: ReplayHeader,
    pub frames: Vec<ReplayDeltaFrame>,
    pub checkpoints: Vec<ReplayCheckpoint>,
    pub final_tick: u64,
    pub final_world_hash: u64,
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
        }

        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(&buf);
        let checksum = hasher.finish();
        write_u64(&mut buf, checksum);
        buf
    }

    /// Decodes and integrity-checks a `.replay` byte stream produced by `ReplayFile::to_bytes`.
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
        if format_version != REPLAY_FORMAT_VERSION {
            return Err(InputError::UnsupportedReplayVersion {
                found: format_version,
                expected: REPLAY_FORMAT_VERSION,
            });
        }

        let seed = reader.read_u64()?;
        let engine_version = reader.read_string()?;
        let map_id = reader.read_string()?;
        let tick_hz = reader.read_u32()?;
        let initial_world_hash = reader.read_u64()?;
        let checkpoint_interval_ticks = reader.read_u64()?;
        let final_tick = reader.read_u64()?;
        let final_world_hash = reader.read_u64()?;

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
            checkpoints.push(ReplayCheckpoint { tick, world_hash });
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
                checkpoint_interval_ticks,
            },
            frames,
            checkpoints,
            final_tick,
            final_world_hash,
        })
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

    /// Records a periodic deterministic world state hash checkpoint.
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
        self.checkpoints.push(ReplayCheckpoint { tick, world_hash });
        Ok(())
    }

    /// Returns the number of sparse delta frames recorded so far.
    #[must_use]
    pub fn recorded_frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Finalizes the recording into a `ReplayFile`.
    #[must_use]
    pub fn finish(self, final_tick: u64, final_world_hash: u64) -> ReplayFile {
        ReplayFile {
            header: self.header,
            frames: self.frames,
            checkpoints: self.checkpoints,
            final_tick,
            final_world_hash,
        }
    }
}

/// Deterministic `InputSource` that reconstructs per-tick `ActionSnapshot`s from a `ReplayFile`.
#[derive(Debug, Clone)]
pub struct ReplayPlayer {
    replay: ReplayFile,
    cursor: usize,
    active_source: InputSourceKind,
    current_actions: BTreeMap<ActionId, ActionValue>,
    checkpoint_map: BTreeMap<u64, u64>,
}

impl ReplayPlayer {
    /// Creates a new player from a decoded `ReplayFile`.
    #[must_use]
    pub fn new(replay: ReplayFile) -> Self {
        let mut checkpoint_map = BTreeMap::new();
        for cp in &replay.checkpoints {
            checkpoint_map.insert(cp.tick, cp.world_hash);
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

    /// Verifies an actual world hash against the recorded checkpoint at `tick`, if one exists.
    pub fn verify_checkpoint(
        &self,
        tick: u64,
        actual_world_hash: u64,
    ) -> Result<Option<()>, InputError> {
        let Some(&expected) = self.checkpoint_map.get(&tick) else {
            return Ok(None);
        };
        if actual_world_hash == expected {
            Ok(Some(()))
        } else {
            Err(InputError::ChecksumMismatch {
                expected,
                actual: actual_world_hash,
            })
        }
    }

    /// Verifies the final simulation world hash against `replay.final_world_hash`.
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
