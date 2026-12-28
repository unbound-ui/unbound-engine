use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use unbound_engine_core::{
    DesyncDiff, DesyncSearchStrategy, DeterministicRng, HashLayer, KeyframeSnapshot,
    LayeredWorldHash, SnapshotTimeline, TimeMachineDriver, TimeMachineError, TimelineConfig,
    WorldHashDiagnostic, diff_snapshot_timelines, hash_to_hex,
};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DivergenceBracket, ExactTickDivergence, InputError,
    InputSourceKind, ReplayCheckpoint, ReplayFile, ReplayHeader, ReplayTailExport,
    ReplayTailWindow, bisect_divergent_tick, fold_blake3_to_u64, locate_divergence_bracket,
};

pub const NET_BRIDGE_SCHEMA_VERSION: u64 = 1;
pub const DESYNC_BUNDLE_DIR_NAME: &str = "desync-bundle";
pub const DESYNC_REPORT_FILE_NAME: &str = "desync-report.json";
pub const LOCAL_TAIL_REPLAY_FILE_NAME: &str = "local-tail.replay";
pub const REMOTE_CHECKSUMS_FILE_NAME: &str = "remote-checksums.json";
pub const MAX_NET_BRIDGE_INPUT_BYTES: usize = 64;
pub const MIN_NET_BRIDGE_PLAYERS: u8 = 2;
pub const MAX_NET_BRIDGE_PLAYERS: u8 = 8;
pub const MAX_NET_BRIDGE_ROLLBACK_FRAMES: u8 = 32;
pub const MAX_NET_BRIDGE_INPUT_DELAY: u8 = 8;
pub const DEFAULT_NET_BRIDGE_REDUNDANT_WINDOW: u8 = 16;
pub const DEFAULT_NET_BRIDGE_TAIL_TICKS: usize = 600;
pub const DEFAULT_NET_BRIDGE_TAIL_BYTES: usize = 512 * 1024;
pub const NET_BRIDGE_PPM_SCALE: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetPlayerHandle(pub u8);

impl NetPlayerHandle {
    #[must_use]
    pub const fn new(index: u8) -> Self {
        Self(index)
    }

    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Display for NetPlayerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "P{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetBridgeError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    InputTooLarge {
        len: usize,
        max: usize,
    },
    UnknownPlayer {
        player: NetPlayerHandle,
        player_count: u8,
    },
    InitialStateNotCaptured,
    RollbackWindowExceeded {
        current_tick: u64,
        target_tick: u64,
        max_rollback_frames: u8,
    },
    MissingSnapshot {
        tick: u64,
    },
    TimeMachine(TimeMachineError),
    Input(InputError),
    Codec(String),
    Io(String),
}

impl fmt::Display for NetBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid net bridge config `{field}`: {reason}")
            }
            Self::InputTooLarge { len, max } => {
                write!(f, "input payload size {len} exceeds maximum {max} bytes")
            }
            Self::UnknownPlayer {
                player,
                player_count,
            } => write!(
                f,
                "player {player} out of range for player_count={player_count}"
            ),
            Self::InitialStateNotCaptured => {
                write!(
                    f,
                    "initial state at tick 0 must be captured before stepping"
                )
            }
            Self::RollbackWindowExceeded {
                current_tick,
                target_tick,
                max_rollback_frames,
            } => write!(
                f,
                "rollback from tick {current_tick} to {target_tick} exceeds max_rollback_frames={max_rollback_frames}"
            ),
            Self::MissingSnapshot { tick } => {
                write!(f, "missing hot-path keyframe snapshot for tick {tick}")
            }
            Self::TimeMachine(err) => write!(f, "time machine error: {err}"),
            Self::Input(err) => write!(f, "input replay error: {err}"),
            Self::Codec(reason) => write!(f, "net bridge codec error: {reason}"),
            Self::Io(reason) => write!(f, "net bridge io error: {reason}"),
        }
    }
}

impl Error for NetBridgeError {}

impl From<TimeMachineError> for NetBridgeError {
    fn from(err: TimeMachineError) -> Self {
        Self::TimeMachine(err)
    }
}

impl From<InputError> for NetBridgeError {
    fn from(err: InputError) -> Self {
        Self::Input(err)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NetBridgeInputBytes {
    bytes: Vec<u8>,
}

impl NetBridgeInputBytes {
    #[must_use]
    pub const fn empty() -> Self {
        Self { bytes: Vec::new() }
    }

    pub fn new(bytes: Vec<u8>) -> Result<Self, NetBridgeError> {
        if bytes.len() > MAX_NET_BRIDGE_INPUT_BYTES {
            return Err(NetBridgeError::InputTooLarge {
                len: bytes.len(),
                max: MAX_NET_BRIDGE_INPUT_BYTES,
            });
        }
        Ok(Self { bytes })
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, NetBridgeError> {
        Self::new(bytes.to_vec())
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetFrameInputs {
    players: BTreeMap<NetPlayerHandle, NetBridgeInputBytes>,
}

impl NetFrameInputs {
    #[must_use]
    pub fn new() -> Self {
        Self {
            players: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, player: NetPlayerHandle, input: NetBridgeInputBytes) {
        self.players.insert(player, input);
    }

    #[must_use]
    pub fn get(&self, player: NetPlayerHandle) -> Option<&NetBridgeInputBytes> {
        self.players.get(&player)
    }

    #[must_use]
    pub fn players(&self) -> &BTreeMap<NetPlayerHandle, NetBridgeInputBytes> {
        &self.players
    }

    #[must_use]
    pub fn encode_deterministic(&self) -> Vec<u8> {
        let estimated = 1 + self
            .players
            .values()
            .map(|input| 2 + input.len())
            .sum::<usize>();
        let mut out = Vec::with_capacity(estimated);
        self.encode_deterministic_into(&mut out);
        out
    }

    /// Appends the deterministic wire encoding of frame inputs into `out`.
    pub fn encode_deterministic_into(&self, out: &mut Vec<u8>) {
        out.push(self.players.len() as u8);
        for (&player, input) in &self.players {
            out.push(player.0);
            out.push(input.len() as u8);
            out.extend_from_slice(input.as_slice());
        }
    }

    pub fn decode_deterministic(bytes: &[u8]) -> Result<Self, NetBridgeError> {
        if bytes.is_empty() {
            return Err(NetBridgeError::Codec(String::from(
                "empty frame input buffer",
            )));
        }
        let count = usize::from(bytes[0]);
        let mut cursor = 1_usize;
        let mut out = Self::new();
        for _ in 0..count {
            if cursor + 2 > bytes.len() {
                return Err(NetBridgeError::Codec(String::from(
                    "truncated player header in frame inputs",
                )));
            }
            let player = NetPlayerHandle(bytes[cursor]);
            let len = usize::from(bytes[cursor + 1]);
            cursor += 2;
            if cursor + len > bytes.len() {
                return Err(NetBridgeError::Codec(String::from(
                    "truncated player payload in frame inputs",
                )));
            }
            let input = NetBridgeInputBytes::from_slice(&bytes[cursor..cursor + len])?;
            cursor += len;
            out.insert(player, input);
        }
        if cursor != bytes.len() {
            return Err(NetBridgeError::Codec(String::from(
                "trailing bytes after frame inputs",
            )));
        }
        Ok(out)
    }

    #[must_use]
    pub fn to_action_snapshot(&self, tick: u64) -> ActionSnapshot {
        let mut snapshot = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
        for (&player, input) in &self.players {
            write_player_input_to_action_snapshot(&mut snapshot, player, input.as_slice());
        }
        snapshot
    }
}

fn push_ascii_decimal(buf: &mut [u8], pos: &mut usize, mut value: usize) {
    let mut digits = [0_u8; 20];
    let mut len = 0_usize;
    loop {
        digits[len] = b'0' + (value % 10) as u8;
        len += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while len > 0 {
        len -= 1;
        buf[*pos] = digits[len];
        *pos += 1;
    }
}

fn format_player_len_action(player: NetPlayerHandle) -> ActionId {
    let mut buf = [0_u8; 24];
    let mut pos = 0_usize;
    buf[pos..pos + 5].copy_from_slice(b"net_p");
    pos += 5;
    push_ascii_decimal(&mut buf, &mut pos, usize::from(player.0));
    buf[pos..pos + 4].copy_from_slice(b"_len");
    pos += 4;
    let name = std::str::from_utf8(&buf[..pos]).unwrap_or("net_p0_len");
    ActionId::from_name(name)
}

fn format_player_byte_action(player: NetPlayerHandle, idx: usize) -> ActionId {
    let mut buf = [0_u8; 32];
    let mut pos = 0_usize;
    buf[pos..pos + 5].copy_from_slice(b"net_p");
    pos += 5;
    push_ascii_decimal(&mut buf, &mut pos, usize::from(player.0));
    buf[pos..pos + 2].copy_from_slice(b"_b");
    pos += 2;
    push_ascii_decimal(&mut buf, &mut pos, idx);
    let name = std::str::from_utf8(&buf[..pos]).unwrap_or("net_p0_b0");
    ActionId::from_name(name)
}

fn write_player_input_to_action_snapshot(
    snapshot: &mut ActionSnapshot,
    player: NetPlayerHandle,
    bytes: &[u8],
) {
    snapshot.set(
        format_player_len_action(player),
        ActionValue::Axis1D(bytes.len() as f32),
    );
    for (idx, &byte) in bytes.iter().enumerate() {
        snapshot.set(
            format_player_byte_action(player, idx),
            ActionValue::Axis1D(f32::from(byte)),
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetBridgeConfig {
    pub session_id: String,
    pub player_count: u8,
    pub local_player: NetPlayerHandle,
    pub max_rollback_frames: u8,
    pub input_delay: u8,
    pub max_prediction_frames: u8,
    pub checksum_interval_ticks: u64,
    pub disconnect_timeout_ticks: u64,
    pub frame_advantage_limit: u8,
    pub output_dir: Option<PathBuf>,
    pub tail_max_ticks: usize,
    pub tail_max_bytes: usize,
}

impl NetBridgeConfig {
    pub fn validate(&self) -> Result<(), NetBridgeError> {
        if self.session_id.trim().is_empty() {
            return Err(NetBridgeError::InvalidConfig {
                field: "session_id",
                reason: String::from("session_id must be non-empty"),
            });
        }
        if self.player_count < MIN_NET_BRIDGE_PLAYERS || self.player_count > MAX_NET_BRIDGE_PLAYERS
        {
            return Err(NetBridgeError::InvalidConfig {
                field: "player_count",
                reason: format!(
                    "must be in {}..={}, got {}",
                    MIN_NET_BRIDGE_PLAYERS, MAX_NET_BRIDGE_PLAYERS, self.player_count
                ),
            });
        }
        if self.local_player.0 >= self.player_count {
            return Err(NetBridgeError::InvalidConfig {
                field: "local_player",
                reason: format!(
                    "player {} must be < player_count={}",
                    self.local_player, self.player_count
                ),
            });
        }
        if self.max_rollback_frames == 0
            || self.max_rollback_frames > MAX_NET_BRIDGE_ROLLBACK_FRAMES
        {
            return Err(NetBridgeError::InvalidConfig {
                field: "max_rollback_frames",
                reason: format!(
                    "must be in 1..={}, got {}",
                    MAX_NET_BRIDGE_ROLLBACK_FRAMES, self.max_rollback_frames
                ),
            });
        }
        if self.input_delay > MAX_NET_BRIDGE_INPUT_DELAY {
            return Err(NetBridgeError::InvalidConfig {
                field: "input_delay",
                reason: format!(
                    "must be <= {}, got {}",
                    MAX_NET_BRIDGE_INPUT_DELAY, self.input_delay
                ),
            });
        }
        if self.max_prediction_frames == 0 || self.max_prediction_frames > self.max_rollback_frames
        {
            return Err(NetBridgeError::InvalidConfig {
                field: "max_prediction_frames",
                reason: format!(
                    "must be in 1..=max_rollback_frames({}), got {}",
                    self.max_rollback_frames, self.max_prediction_frames
                ),
            });
        }
        if self.checksum_interval_ticks == 0 {
            return Err(NetBridgeError::InvalidConfig {
                field: "checksum_interval_ticks",
                reason: String::from("must be >= 1"),
            });
        }
        if self.disconnect_timeout_ticks == 0 {
            return Err(NetBridgeError::InvalidConfig {
                field: "disconnect_timeout_ticks",
                reason: String::from("must be >= 1"),
            });
        }
        if self.tail_max_ticks == 0 {
            return Err(NetBridgeError::InvalidConfig {
                field: "tail_max_ticks",
                reason: String::from("must be >= 1"),
            });
        }
        if self.tail_max_bytes == 0 {
            return Err(NetBridgeError::InvalidConfig {
                field: "tail_max_bytes",
                reason: String::from("must be >= 1"),
            });
        }
        Ok(())
    }

    #[must_use]
    pub const fn snapshot_ring_capacity(&self) -> usize {
        self.max_rollback_frames as usize + 1
    }
}

#[derive(Debug, Clone)]
pub struct RollbackSnapshotWindow {
    slots: Vec<Option<KeyframeSnapshot>>,
}

impl RollbackSnapshotWindow {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            slots: vec![None; cap],
        }
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn slot_for_tick(&self, tick: u64) -> usize {
        (tick as usize) % self.slots.len()
    }

    pub fn store(&mut self, snapshot: KeyframeSnapshot) -> usize {
        let slot = self.slot_for_tick(snapshot.tick);
        self.slots[slot] = Some(snapshot);
        slot
    }

    #[must_use]
    pub fn get(&self, tick: u64) -> Option<&KeyframeSnapshot> {
        let slot = self.slot_for_tick(tick);
        self.slots[slot]
            .as_ref()
            .filter(|snapshot| snapshot.tick == tick)
    }

    pub fn clear(&mut self) {
        self.slots.fill(None);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetBridgePacket {
    RedundantInputs {
        from: NetPlayerHandle,
        entries: Vec<(u64, NetBridgeInputBytes)>,
        last_acked_tick: Option<u64>,
        frame_advantage: i16,
    },
    ChecksumHeartbeat {
        from: NetPlayerHandle,
        tick: u64,
        world_hash_u64: u64,
        world_hash_prefix: [u8; 8],
    },
    DesyncProbeRequest {
        from: NetPlayerHandle,
        tick: u64,
    },
    LayeredChecksumExchange {
        from: NetPlayerHandle,
        tick: u64,
        layered_hash: LayeredWorldHash,
    },
}

pub trait NetBridgeTransport {
    fn send(&mut self, from: NetPlayerHandle, to: NetPlayerHandle, packet: NetBridgePacket);

    fn poll_recv(&mut self, to: NetPlayerHandle) -> Vec<NetBridgePacket>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryBridgeLinkProfile {
    pub base_latency_ticks: u32,
    pub jitter_ticks: u32,
    pub loss_rate_ppm: u32,
    pub reorder_rate_ppm: u32,
    pub duplicate_rate_ppm: u32,
    pub blackout_windows: Vec<(u64, u64)>,
}

impl InMemoryBridgeLinkProfile {
    #[must_use]
    pub const fn lossless_zero_latency() -> Self {
        Self {
            base_latency_ticks: 0,
            jitter_ticks: 0,
            loss_rate_ppm: 0,
            reorder_rate_ppm: 0,
            duplicate_rate_ppm: 0,
            blackout_windows: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), NetBridgeError> {
        if self.loss_rate_ppm > NET_BRIDGE_PPM_SCALE {
            return Err(NetBridgeError::InvalidConfig {
                field: "loss_rate_ppm",
                reason: format!("must be <= {NET_BRIDGE_PPM_SCALE}"),
            });
        }
        if self.reorder_rate_ppm > NET_BRIDGE_PPM_SCALE {
            return Err(NetBridgeError::InvalidConfig {
                field: "reorder_rate_ppm",
                reason: format!("must be <= {NET_BRIDGE_PPM_SCALE}"),
            });
        }
        if self.duplicate_rate_ppm > NET_BRIDGE_PPM_SCALE {
            return Err(NetBridgeError::InvalidConfig {
                field: "duplicate_rate_ppm",
                reason: format!("must be <= {NET_BRIDGE_PPM_SCALE}"),
            });
        }
        Ok(())
    }

    fn is_in_blackout(&self, sim_tick: u64) -> bool {
        self.blackout_windows
            .iter()
            .any(|&(start, end)| sim_tick >= start && sim_tick <= end)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InMemoryBridgeNetStats {
    pub packets_sent: u64,
    pub packets_delivered: u64,
    pub packets_dropped: u64,
    pub packets_duplicated: u64,
    pub packets_reordered: u64,
}

#[derive(Debug, Clone)]
struct ScheduledBridgePacket {
    to: NetPlayerHandle,
    packet: NetBridgePacket,
}

#[derive(Debug, Clone)]
pub struct InMemoryBridgeNetSim {
    sim_tick: u64,
    next_seq: u64,
    rng: DeterministicRng,
    profile: InMemoryBridgeLinkProfile,
    queue: BTreeMap<(u64, u64), ScheduledBridgePacket>,
    stats: InMemoryBridgeNetStats,
    ready_keys_scratch: Vec<(u64, u64)>,
}

impl InMemoryBridgeNetSim {
    pub fn new(seed: u64, profile: InMemoryBridgeLinkProfile) -> Result<Self, NetBridgeError> {
        profile.validate()?;
        Ok(Self {
            sim_tick: 0,
            next_seq: 0,
            rng: DeterministicRng::new(seed),
            profile,
            queue: BTreeMap::new(),
            stats: InMemoryBridgeNetStats::default(),
            ready_keys_scratch: Vec::new(),
        })
    }

    pub fn advance_sim_tick(&mut self) {
        self.sim_tick = self.sim_tick.saturating_add(1);
    }

    #[must_use]
    pub const fn sim_tick(&self) -> u64 {
        self.sim_tick
    }

    #[must_use]
    pub const fn stats(&self) -> InMemoryBridgeNetStats {
        self.stats
    }

    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.queue.len()
    }

    fn roll_ppm(&mut self, threshold_ppm: u32) -> bool {
        if threshold_ppm == 0 {
            return false;
        }
        if threshold_ppm >= NET_BRIDGE_PPM_SCALE {
            return true;
        }
        (self.rng.next_u64() % u64::from(NET_BRIDGE_PPM_SCALE)) < u64::from(threshold_ppm)
    }

    fn compute_delivery_tick(&mut self) -> (u64, bool) {
        let mut delay = u64::from(self.profile.base_latency_ticks);
        if self.profile.jitter_ticks > 0 {
            let span = u64::from(self.profile.jitter_ticks) * 2 + 1;
            let offset = self.rng.next_u64() % span;
            let signed = offset as i64 - i64::from(self.profile.jitter_ticks);
            let adjusted = (delay as i64 + signed).max(0) as u64;
            delay = adjusted;
        }
        let mut reordered = false;
        if self.roll_ppm(self.profile.reorder_rate_ppm) {
            delay = delay.saturating_add(1 + (self.rng.next_u64() % 3));
            reordered = true;
        }
        (self.sim_tick.saturating_add(delay), reordered)
    }

    fn enqueue(&mut self, deliver_tick: u64, to: NetPlayerHandle, packet: NetBridgePacket) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.queue
            .insert((deliver_tick, seq), ScheduledBridgePacket { to, packet });
    }
}

impl NetBridgeTransport for InMemoryBridgeNetSim {
    fn send(&mut self, _from: NetPlayerHandle, to: NetPlayerHandle, packet: NetBridgePacket) {
        self.stats.packets_sent = self.stats.packets_sent.saturating_add(1);
        if self.profile.is_in_blackout(self.sim_tick) || self.roll_ppm(self.profile.loss_rate_ppm) {
            self.stats.packets_dropped = self.stats.packets_dropped.saturating_add(1);
            return;
        }

        let (deliver_tick, reordered) = self.compute_delivery_tick();
        if reordered {
            self.stats.packets_reordered = self.stats.packets_reordered.saturating_add(1);
        }
        if self.roll_ppm(self.profile.duplicate_rate_ppm) {
            self.stats.packets_duplicated = self.stats.packets_duplicated.saturating_add(1);
            let dup_tick = deliver_tick.saturating_add(1);
            self.enqueue(dup_tick, to, packet.clone());
        }
        self.enqueue(deliver_tick, to, packet);
    }

    fn poll_recv(&mut self, to: NetPlayerHandle) -> Vec<NetBridgePacket> {
        self.ready_keys_scratch.clear();
        for (&key, item) in &self.queue {
            if key.0 > self.sim_tick {
                break;
            }
            if item.to == to {
                self.ready_keys_scratch.push(key);
            }
        }

        let mut delivered = Vec::with_capacity(self.ready_keys_scratch.len());
        for &key in &self.ready_keys_scratch {
            if let Some(item) = self.queue.remove(&key) {
                self.stats.packets_delivered = self.stats.packets_delivered.saturating_add(1);
                delivered.push(item.packet);
            }
        }
        delivered
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetBridgeStallReason {
    PredictionWindowFull {
        blocked_on: NetPlayerHandle,
        confirmed_tick: u64,
    },
    RollbackDepthLimit {
        confirmed_tick: u64,
    },
    FrameAdvantageThrottle {
        advantage: i32,
        limit: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDesyncDetails {
    pub detected_tick: u64,
    pub remote_player: NetPlayerHandle,
    pub local_hash: LayeredWorldHash,
    pub remote_hash: LayeredWorldHash,
    pub diagnostic: WorldHashDiagnostic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesyncBundleArtifact {
    pub bundle_dir: PathBuf,
    pub report_path: PathBuf,
    pub tail_replay_path: PathBuf,
    pub remote_checksums_path: PathBuf,
    pub detected_tick: u64,
    pub first_divergent_layer: Option<HashLayer>,
    pub divergent_mask: u8,
    pub tail_frame_count: usize,
    pub remote_checkpoint_count: usize,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetBridgeEvent {
    RollbackExecuted {
        from_tick: u64,
        to_tick: u64,
        depth: u64,
    },
    ChecksumVerified {
        tick: u64,
        remote: NetPlayerHandle,
    },
    DesyncDetected(NetDesyncDetails),
    DesyncBundleExported(DesyncBundleArtifact),
    PeerDisconnected {
        player: NetPlayerHandle,
        last_heard_step: u64,
        current_step: u64,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetBridgeStepOutcome {
    Advanced {
        tick: u64,
        world_hash: LayeredWorldHash,
        rolled_back: bool,
        rollback_depth: u64,
        confirmed_tick: u64,
    },
    Stalled {
        tick: u64,
        reason: NetBridgeStallReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetBridgeStats {
    pub current_tick: u64,
    pub confirmed_tick: u64,
    pub committed_audit_tick: u64,
    pub rollback_count: u64,
    pub max_rollback_depth: u64,
    pub resimulated_frames: u64,
    pub stall_count: u64,
    pub checksums_verified: u64,
    pub desync_count: u64,
    pub bundles_exported: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DesyncBisectionResult {
    pub bracket: DivergenceBracket,
    pub exact: ExactTickDivergence,
    pub timeline_diff: DesyncDiff,
    pub repro_replay: Option<ReplayFile>,
}

#[derive(Debug, Clone)]
struct PeerChannelState {
    confirmed_inputs: BTreeMap<u64, NetBridgeInputBytes>,
    contiguous_confirmed_tick: u64,
    last_acked_local_tick: Option<u64>,
    last_remote_frame_advantage: i16,
    last_heard_step: u64,
    disconnected: bool,
}

impl PeerChannelState {
    fn new(input_delay: u8) -> Self {
        let mut confirmed_inputs = BTreeMap::new();
        for tick in 1..=u64::from(input_delay) {
            confirmed_inputs.insert(tick, NetBridgeInputBytes::empty());
        }
        Self {
            confirmed_inputs,
            contiguous_confirmed_tick: u64::from(input_delay),
            last_acked_local_tick: None,
            last_remote_frame_advantage: 0,
            last_heard_step: 0,
            disconnected: false,
        }
    }

    fn insert_confirmed(&mut self, tick: u64, input: NetBridgeInputBytes) -> bool {
        if tick == 0 || tick <= self.contiguous_confirmed_tick {
            return false;
        }
        if self.confirmed_inputs.contains_key(&tick) {
            return false;
        }
        self.confirmed_inputs.insert(tick, input);
        let mut next = self.contiguous_confirmed_tick + 1;
        while self.confirmed_inputs.contains_key(&next) {
            self.contiguous_confirmed_tick = next;
            next += 1;
        }
        true
    }

    fn last_confirmed_slice_at_or_before(&self, tick: u64) -> &[u8] {
        self.confirmed_inputs
            .range(..=tick)
            .next_back()
            .map_or(&[], |(_, input)| input.as_slice())
    }

    fn prune_below(&mut self, min_tick: u64) {
        if min_tick <= 1 {
            return;
        }
        let keep = self.confirmed_inputs.split_off(&min_tick);
        self.confirmed_inputs = keep;
    }
}

pub struct RollbackTimeMachineBridge {
    config: NetBridgeConfig,
    replay_header: ReplayHeader,
    initial_captured: bool,
    next_tick: u64,
    local_step_counter: u64,
    confirmed_tick: u64,
    committed_audit_tick: u64,
    earliest_mispredicted_tick: Option<u64>,
    snapshot_window: RollbackSnapshotWindow,
    audit_timeline: SnapshotTimeline,
    tail_window: ReplayTailWindow,
    peers: BTreeMap<NetPlayerHandle, PeerChannelState>,
    predicted_inputs: BTreeMap<(NetPlayerHandle, u64), NetBridgeInputBytes>,
    local_world_hashes: BTreeMap<u64, LayeredWorldHash>,
    sent_heartbeats: BTreeSet<u64>,
    remote_heartbeats: BTreeMap<(NetPlayerHandle, u64), (u64, [u8; 8])>,
    verified_heartbeats: BTreeSet<(NetPlayerHandle, u64)>,
    requested_desync_probes: BTreeSet<(NetPlayerHandle, u64)>,
    remote_layered_hashes: BTreeMap<(NetPlayerHandle, u64), LayeredWorldHash>,
    reported_desyncs: BTreeSet<(NetPlayerHandle, u64)>,
    outbound: Vec<(NetPlayerHandle, NetBridgePacket)>,
    events: Vec<NetBridgeEvent>,
    stats: NetBridgeStats,
    encoded_input_scratch: Vec<u8>,
    redundant_targets_scratch: Vec<(NetPlayerHandle, Option<u64>, u64)>,
    layered_reconcile_scratch: Vec<((NetPlayerHandle, u64), LayeredWorldHash)>,
}

impl RollbackTimeMachineBridge {
    pub fn new(
        config: NetBridgeConfig,
        replay_header: ReplayHeader,
        timeline_config: TimelineConfig,
    ) -> Result<Self, NetBridgeError> {
        config.validate()?;
        let audit_timeline =
            SnapshotTimeline::new(u64::from(config.local_player.0), timeline_config)?;
        let tail_window = ReplayTailWindow::new(
            replay_header.clone(),
            config.tail_max_ticks,
            config.tail_max_bytes,
        )?;
        let snapshot_window = RollbackSnapshotWindow::new(config.snapshot_ring_capacity());

        let mut peers = BTreeMap::new();
        for id in 0..config.player_count {
            peers.insert(
                NetPlayerHandle(id),
                PeerChannelState::new(config.input_delay),
            );
        }

        let confirmed_tick = u64::from(config.input_delay);
        let player_count = usize::from(config.player_count);
        let stats = NetBridgeStats {
            confirmed_tick,
            ..NetBridgeStats::default()
        };

        Ok(Self {
            config,
            replay_header,
            initial_captured: false,
            next_tick: 1,
            local_step_counter: 0,
            confirmed_tick,
            committed_audit_tick: 0,
            earliest_mispredicted_tick: None,
            snapshot_window,
            audit_timeline,
            tail_window,
            peers,
            predicted_inputs: BTreeMap::new(),
            local_world_hashes: BTreeMap::new(),
            sent_heartbeats: BTreeSet::new(),
            remote_heartbeats: BTreeMap::new(),
            verified_heartbeats: BTreeSet::new(),
            requested_desync_probes: BTreeSet::new(),
            remote_layered_hashes: BTreeMap::new(),
            reported_desyncs: BTreeSet::new(),
            outbound: Vec::new(),
            events: Vec::new(),
            stats,
            encoded_input_scratch: Vec::with_capacity(
                1 + player_count * (2 + MAX_NET_BRIDGE_INPUT_BYTES),
            ),
            redundant_targets_scratch: Vec::with_capacity(player_count),
            layered_reconcile_scratch: Vec::new(),
        })
    }

    pub fn capture_initial_state<D: TimeMachineDriver>(
        &mut self,
        driver: &mut D,
    ) -> Result<LayeredWorldHash, NetBridgeError> {
        let initial_snapshot = driver.capture_keyframe(0)?;
        let initial_hash = initial_snapshot.world_hash;
        self.snapshot_window.store(initial_snapshot.clone());
        self.local_world_hashes.insert(0, initial_hash);
        self.audit_timeline.record_tick_hash(0, initial_hash)?;
        let _ = self.audit_timeline.record_keyframe(initial_snapshot)?;
        self.replay_header = self
            .replay_header
            .clone()
            .with_initial_layered_hash(initial_hash);
        self.tail_window = ReplayTailWindow::new(
            self.replay_header.clone(),
            self.config.tail_max_ticks,
            self.config.tail_max_bytes,
        )?;
        self.initial_captured = true;
        Ok(initial_hash)
    }

    #[must_use]
    pub const fn config(&self) -> &NetBridgeConfig {
        &self.config
    }

    #[must_use]
    pub const fn local_player(&self) -> NetPlayerHandle {
        self.config.local_player
    }

    #[must_use]
    pub const fn stats(&self) -> NetBridgeStats {
        self.stats
    }

    #[must_use]
    pub const fn audit_timeline(&self) -> &SnapshotTimeline {
        &self.audit_timeline
    }

    #[must_use]
    pub const fn tail_window(&self) -> &ReplayTailWindow {
        &self.tail_window
    }

    #[must_use]
    pub fn local_world_hash_at(&self, tick: u64) -> Option<LayeredWorldHash> {
        self.local_world_hashes.get(&tick).copied()
    }

    #[must_use]
    pub fn remote_layered_hashes_for(
        &self,
        remote: NetPlayerHandle,
    ) -> BTreeMap<u64, LayeredWorldHash> {
        self.remote_layered_hashes
            .iter()
            .filter(|&(&(player, _), _)| player == remote)
            .map(|(&(_, tick), &hash)| (tick, hash))
            .collect()
    }

    pub fn drain_events(&mut self) -> Vec<NetBridgeEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn drain_outbound(&mut self) -> Vec<(NetPlayerHandle, NetBridgePacket)> {
        std::mem::take(&mut self.outbound)
    }

    pub fn flush_outbound<T: NetBridgeTransport>(&mut self, transport: &mut T) -> usize {
        let count = self.outbound.len();
        let from = self.config.local_player;
        for (to, packet) in self.outbound.drain(..) {
            transport.send(from, to, packet);
        }
        count
    }

    pub fn poll_transport<T: NetBridgeTransport>(
        &mut self,
        transport: &mut T,
    ) -> Result<usize, NetBridgeError> {
        let packets = transport.poll_recv(self.config.local_player);
        let count = packets.len();
        for packet in packets {
            self.receive_packet(packet)?;
        }
        Ok(count)
    }

    pub fn receive_packet(&mut self, packet: NetBridgePacket) -> Result<(), NetBridgeError> {
        match packet {
            NetBridgePacket::RedundantInputs {
                from,
                entries,
                last_acked_tick,
                frame_advantage,
            } => {
                self.validate_player(from)?;
                if from == self.config.local_player {
                    return Ok(());
                }
                let step = self.local_step_counter;
                if let Some(peer) = self.peers.get_mut(&from) {
                    peer.last_heard_step = step;
                    peer.last_remote_frame_advantage = frame_advantage;
                    if let Some(acked) = last_acked_tick {
                        peer.last_acked_local_tick = Some(
                            peer.last_acked_local_tick
                                .map_or(acked, |prev| prev.max(acked)),
                        );
                    }
                }
                for (tick, input) in entries {
                    let newly_inserted = self
                        .peers
                        .get_mut(&from)
                        .is_some_and(|peer| peer.insert_confirmed(tick, input.clone()));
                    if newly_inserted
                        && let Some(predicted) = self.predicted_inputs.get(&(from, tick))
                        && predicted != &input
                    {
                        self.earliest_mispredicted_tick = Some(
                            self.earliest_mispredicted_tick
                                .map_or(tick, |prev| prev.min(tick)),
                        );
                    }
                }
                self.recompute_confirmed_tick();
                self.reconcile_confirmed_checksums()?;
            }
            NetBridgePacket::ChecksumHeartbeat {
                from,
                tick,
                world_hash_u64,
                world_hash_prefix,
            } => {
                self.validate_player(from)?;
                if from == self.config.local_player {
                    return Ok(());
                }
                if let Some(peer) = self.peers.get_mut(&from) {
                    peer.last_heard_step = self.local_step_counter;
                }
                self.remote_heartbeats
                    .insert((from, tick), (world_hash_u64, world_hash_prefix));
                self.reconcile_confirmed_checksums()?;
            }
            NetBridgePacket::DesyncProbeRequest { from, tick } => {
                self.validate_player(from)?;
                if from == self.config.local_player {
                    return Ok(());
                }
                if let Some(peer) = self.peers.get_mut(&from) {
                    peer.last_heard_step = self.local_step_counter;
                }
                if tick <= self.committed_audit_tick
                    && let Some(&layered_hash) = self.local_world_hashes.get(&tick)
                {
                    self.outbound.push((
                        from,
                        NetBridgePacket::LayeredChecksumExchange {
                            from: self.config.local_player,
                            tick,
                            layered_hash,
                        },
                    ));
                }
            }
            NetBridgePacket::LayeredChecksumExchange {
                from,
                tick,
                layered_hash,
            } => {
                self.validate_player(from)?;
                if from == self.config.local_player {
                    return Ok(());
                }
                if let Some(peer) = self.peers.get_mut(&from) {
                    peer.last_heard_step = self.local_step_counter;
                }
                self.remote_layered_hashes
                    .insert((from, tick), layered_hash);
                self.reconcile_confirmed_checksums()?;
            }
        }
        Ok(())
    }

    pub fn step_frame<D: TimeMachineDriver>(
        &mut self,
        driver: &mut D,
        local_input: NetBridgeInputBytes,
    ) -> Result<NetBridgeStepOutcome, NetBridgeError> {
        if !self.initial_captured {
            return Err(NetBridgeError::InitialStateNotCaptured);
        }

        self.local_step_counter = self.local_step_counter.saturating_add(1);
        self.check_peer_disconnects();

        let target_input_tick = self
            .next_tick
            .saturating_add(u64::from(self.config.input_delay));
        let local_player = self.config.local_player;
        if let Some(peer) = self.peers.get_mut(&local_player) {
            peer.insert_confirmed(target_input_tick, local_input);
        }
        self.recompute_confirmed_tick();
        self.enqueue_redundant_inputs();

        let (rolled_back, rollback_depth) = self.execute_pending_rollback(driver)?;
        self.commit_confirmed_audit_frames()?;

        if let Some(reason) = self.check_stall_condition() {
            self.stats.stall_count = self.stats.stall_count.saturating_add(1);
            return Ok(NetBridgeStepOutcome::Stalled {
                tick: self.next_tick,
                reason,
            });
        }

        let tick = self.next_tick;
        self.encode_frame_inputs_into_scratch(tick, true);
        let world_hash = driver.step_tick(tick, Some(&self.encoded_input_scratch))?;
        let snapshot = driver.capture_keyframe(tick)?;
        self.snapshot_window.store(snapshot);
        self.local_world_hashes.insert(tick, world_hash);

        self.next_tick = tick.saturating_add(1);
        self.stats.current_tick = tick;

        self.commit_confirmed_audit_frames()?;
        self.reconcile_confirmed_checksums()?;
        self.prune_old_records();

        Ok(NetBridgeStepOutcome::Advanced {
            tick,
            world_hash,
            rolled_back,
            rollback_depth,
            confirmed_tick: self.confirmed_tick,
        })
    }

    pub fn export_desync_bundle(
        &self,
        desync: &NetDesyncDetails,
        output_dir: &Path,
    ) -> Result<DesyncBundleArtifact, NetBridgeError> {
        let bundle_dir = output_dir.join(DESYNC_BUNDLE_DIR_NAME).join(format!(
            "{}-tick-{}",
            sanitize_path_component(&self.config.session_id),
            desync.detected_tick
        ));
        fs::create_dir_all(&bundle_dir).map_err(|err| {
            NetBridgeError::Io(format!(
                "failed to create desync bundle dir `{}`: {err}",
                bundle_dir.display()
            ))
        })?;

        let tail_export = self.export_local_tail_replay()?;
        let replay_bytes = tail_export.replay.to_bytes();
        let tail_replay_path = bundle_dir.join(LOCAL_TAIL_REPLAY_FILE_NAME);
        write_file_atomic(&tail_replay_path, &replay_bytes)?;

        let remote_checkpoints = self.collect_remote_checkpoints(desync);
        let remote_json = render_remote_checksums_json(&self.replay_header, &remote_checkpoints);
        let remote_checksums_path = bundle_dir.join(REMOTE_CHECKSUMS_FILE_NAME);
        write_file_atomic(&remote_checksums_path, remote_json.as_bytes())?;

        let report_json = render_desync_report_json(&self.config, &self.stats, desync);
        let report_path = bundle_dir.join(DESYNC_REPORT_FILE_NAME);
        write_file_atomic(&report_path, report_json.as_bytes())?;

        Ok(DesyncBundleArtifact {
            bundle_dir,
            report_path,
            tail_replay_path,
            remote_checksums_path,
            detected_tick: desync.detected_tick,
            first_divergent_layer: desync.diagnostic.first_divergent,
            divergent_mask: desync.diagnostic.divergent_mask,
            tail_frame_count: tail_export.frame_count,
            remote_checkpoint_count: remote_checkpoints.len(),
        })
    }

    pub fn export_local_tail_replay(&self) -> Result<ReplayTailExport, NetBridgeError> {
        let final_tick = self.committed_audit_tick;
        let final_layered = self.audit_timeline.hash_at(final_tick);
        let final_world_hash = final_layered.map_or(0, |h| fold_blake3_to_u64(&h.world_hash));
        Ok(self
            .tail_window
            .export_tail_replay(final_tick, final_world_hash, final_layered)?)
    }

    fn validate_player(&self, player: NetPlayerHandle) -> Result<(), NetBridgeError> {
        if player.0 >= self.config.player_count {
            return Err(NetBridgeError::UnknownPlayer {
                player,
                player_count: self.config.player_count,
            });
        }
        Ok(())
    }

    fn check_peer_disconnects(&mut self) {
        let local = self.config.local_player;
        let step = self.local_step_counter;
        let timeout = self.config.disconnect_timeout_ticks;
        for (&player, peer) in &mut self.peers {
            if player == local || peer.disconnected {
                continue;
            }
            if step.saturating_sub(peer.last_heard_step) >= timeout {
                peer.disconnected = true;
                self.events.push(NetBridgeEvent::PeerDisconnected {
                    player,
                    last_heard_step: peer.last_heard_step,
                    current_step: step,
                });
            }
        }
    }

    fn recompute_confirmed_tick(&mut self) {
        let min_confirmed = self
            .peers
            .values()
            .map(|peer| peer.contiguous_confirmed_tick)
            .min()
            .unwrap_or(0);
        if min_confirmed > self.confirmed_tick {
            self.confirmed_tick = min_confirmed;
            self.stats.confirmed_tick = min_confirmed;
        }
    }

    fn enqueue_redundant_inputs(&mut self) {
        let local = self.config.local_player;
        let Some(local_peer) = self.peers.get(&local) else {
            return;
        };
        let latest_local_tick = local_peer.contiguous_confirmed_tick;
        if latest_local_tick == 0 {
            return;
        }
        let max_window = u64::from(DEFAULT_NET_BRIDGE_REDUNDANT_WINDOW);
        self.redundant_targets_scratch.clear();
        for (&player, peer) in &self.peers {
            if player != local {
                self.redundant_targets_scratch.push((
                    player,
                    peer.last_acked_local_tick,
                    peer.contiguous_confirmed_tick,
                ));
            }
        }

        for &(remote, remote_acked_local, remote_contiguous) in &self.redundant_targets_scratch {
            let start_tick = match remote_acked_local {
                Some(acked) => acked.saturating_add(1),
                None => latest_local_tick
                    .saturating_sub(max_window.saturating_sub(1))
                    .max(1),
            };
            let clamped_start = start_tick
                .max(
                    latest_local_tick
                        .saturating_sub(max_window.saturating_sub(1))
                        .max(1),
                )
                .min(latest_local_tick);
            let span = latest_local_tick.saturating_sub(clamped_start) as usize + 1;
            let mut entries = Vec::with_capacity(span);
            for tick in clamped_start..=latest_local_tick {
                if let Some(input) = local_peer.confirmed_inputs.get(&tick) {
                    entries.push((tick, input.clone()));
                }
            }
            if entries.is_empty() {
                continue;
            }
            let local_adv = (self.next_tick.saturating_sub(1) as i64 - remote_contiguous as i64)
                .clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
            self.outbound.push((
                remote,
                NetBridgePacket::RedundantInputs {
                    from: local,
                    entries,
                    last_acked_tick: if remote_contiguous > 0 {
                        Some(remote_contiguous)
                    } else {
                        None
                    },
                    frame_advantage: local_adv,
                },
            ));
        }
    }

    fn execute_pending_rollback<D: TimeMachineDriver>(
        &mut self,
        driver: &mut D,
    ) -> Result<(bool, u64), NetBridgeError> {
        let Some(mispredicted_tick) = self.earliest_mispredicted_tick.take() else {
            return Ok((false, 0));
        };
        let last_simulated = self.next_tick.saturating_sub(1);
        if mispredicted_tick == 0 || mispredicted_tick > last_simulated {
            return Ok((false, 0));
        }

        let depth = last_simulated
            .saturating_sub(mispredicted_tick)
            .saturating_add(1);
        if depth > u64::from(self.config.max_rollback_frames) {
            return Err(NetBridgeError::RollbackWindowExceeded {
                current_tick: last_simulated,
                target_tick: mispredicted_tick,
                max_rollback_frames: self.config.max_rollback_frames,
            });
        }

        let restore_tick = mispredicted_tick - 1;
        let snapshot = self
            .snapshot_window
            .get(restore_tick)
            .ok_or(NetBridgeError::MissingSnapshot { tick: restore_tick })?;
        driver.restore_keyframe(snapshot)?;

        for tick in mispredicted_tick..=last_simulated {
            self.encode_frame_inputs_into_scratch(tick, true);
            let world_hash = driver.step_tick(tick, Some(&self.encoded_input_scratch))?;
            let keyframe = driver.capture_keyframe(tick)?;
            self.snapshot_window.store(keyframe);
            self.local_world_hashes.insert(tick, world_hash);
            self.stats.resimulated_frames = self.stats.resimulated_frames.saturating_add(1);
        }

        self.stats.rollback_count = self.stats.rollback_count.saturating_add(1);
        self.stats.max_rollback_depth = self.stats.max_rollback_depth.max(depth);
        self.events.push(NetBridgeEvent::RollbackExecuted {
            from_tick: last_simulated,
            to_tick: mispredicted_tick,
            depth,
        });
        Ok((true, depth))
    }

    fn check_stall_condition(&self) -> Option<NetBridgeStallReason> {
        let last_simulated = self.next_tick.saturating_sub(1);
        let unconfirmed_depth = last_simulated.saturating_sub(self.confirmed_tick);
        if unconfirmed_depth >= u64::from(self.config.max_rollback_frames) {
            return Some(NetBridgeStallReason::RollbackDepthLimit {
                confirmed_tick: self.confirmed_tick,
            });
        }

        let local = self.config.local_player;
        for (&player, peer) in &self.peers {
            if player == local {
                continue;
            }
            let ahead = self
                .next_tick
                .saturating_sub(peer.contiguous_confirmed_tick.saturating_add(1));
            if ahead >= u64::from(self.config.max_prediction_frames) {
                return Some(NetBridgeStallReason::PredictionWindowFull {
                    blocked_on: player,
                    confirmed_tick: self.confirmed_tick,
                });
            }
            if self.config.frame_advantage_limit > 0 {
                let local_adv = (last_simulated as i64) - (peer.contiguous_confirmed_tick as i64);
                let advantage_diff = (local_adv - i64::from(peer.last_remote_frame_advantage)) / 2;
                if advantage_diff > i64::from(self.config.frame_advantage_limit) {
                    return Some(NetBridgeStallReason::FrameAdvantageThrottle {
                        advantage: advantage_diff as i32,
                        limit: self.config.frame_advantage_limit,
                    });
                }
            }
        }
        None
    }

    fn encode_frame_inputs_into_scratch(&mut self, tick: u64, record_predictions: bool) {
        self.encoded_input_scratch.clear();
        self.encoded_input_scratch.push(self.peers.len() as u8);
        let local = self.config.local_player;
        for (&player, peer) in &self.peers {
            self.encoded_input_scratch.push(player.0);
            if let Some(confirmed) = peer.confirmed_inputs.get(&tick) {
                let bytes = confirmed.as_slice();
                self.encoded_input_scratch.push(bytes.len() as u8);
                self.encoded_input_scratch.extend_from_slice(bytes);
                if record_predictions && player != local {
                    self.predicted_inputs.remove(&(player, tick));
                }
            } else {
                let bytes = peer.last_confirmed_slice_at_or_before(tick);
                self.encoded_input_scratch.push(bytes.len() as u8);
                self.encoded_input_scratch.extend_from_slice(bytes);
                if record_predictions && player != local {
                    let predicted = NetBridgeInputBytes {
                        bytes: bytes.to_vec(),
                    };
                    self.predicted_inputs.insert((player, tick), predicted);
                }
            }
        }
    }

    fn build_action_snapshot_for_tick(&self, tick: u64) -> ActionSnapshot {
        let mut snapshot = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
        for (&player, peer) in &self.peers {
            let bytes = peer.confirmed_inputs.get(&tick).map_or_else(
                || peer.last_confirmed_slice_at_or_before(tick),
                NetBridgeInputBytes::as_slice,
            );
            write_player_input_to_action_snapshot(&mut snapshot, player, bytes);
        }
        snapshot
    }

    fn commit_confirmed_audit_frames(&mut self) -> Result<(), NetBridgeError> {
        let last_simulated = self.next_tick.saturating_sub(1);
        let commit_target = self.confirmed_tick.min(last_simulated);
        if commit_target <= self.committed_audit_tick {
            return Ok(());
        }

        let start = self.committed_audit_tick + 1;
        for tick in start..=commit_target {
            let Some(&layered_hash) = self.local_world_hashes.get(&tick) else {
                break;
            };
            self.encode_frame_inputs_into_scratch(tick, false);
            self.audit_timeline
                .record_input(tick, self.encoded_input_scratch.clone());
            self.audit_timeline.record_tick_hash(tick, layered_hash)?;

            if self.audit_timeline.should_capture_keyframe(tick)
                && let Some(snapshot) = self.snapshot_window.get(tick).cloned()
            {
                let _ = self.audit_timeline.record_keyframe(snapshot)?;
            }

            let action_snapshot = self.build_action_snapshot_for_tick(tick);
            self.tail_window.record_tick(&action_snapshot)?;

            if tick % self.config.checksum_interval_ticks == 0 {
                self.tail_window
                    .record_layered_checkpoint(tick, layered_hash)?;
                self.emit_checksum_heartbeat(tick, layered_hash);
            }

            self.committed_audit_tick = tick;
            self.stats.committed_audit_tick = tick;
        }
        Ok(())
    }

    fn emit_checksum_heartbeat(&mut self, tick: u64, layered_hash: LayeredWorldHash) {
        if !self.sent_heartbeats.insert(tick) {
            return;
        }
        let world_hash_u64 = fold_blake3_to_u64(&layered_hash.world_hash);
        let mut prefix = [0_u8; 8];
        prefix.copy_from_slice(&layered_hash.world_hash[..8]);
        let local = self.config.local_player;
        for &remote in self.peers.keys() {
            if remote == local {
                continue;
            }
            self.outbound.push((
                remote,
                NetBridgePacket::ChecksumHeartbeat {
                    from: local,
                    tick,
                    world_hash_u64,
                    world_hash_prefix: prefix,
                },
            ));
        }
    }

    fn reconcile_confirmed_checksums(&mut self) -> Result<(), NetBridgeError> {
        let local = self.config.local_player;
        for (&(remote, tick), &(remote_u64, remote_prefix)) in &self.remote_heartbeats {
            if tick > self.committed_audit_tick {
                continue;
            }
            if self.verified_heartbeats.contains(&(remote, tick)) {
                continue;
            }
            let Some(&local_layered) = self.local_world_hashes.get(&tick) else {
                continue;
            };
            let local_u64 = fold_blake3_to_u64(&local_layered.world_hash);
            let mut local_prefix = [0_u8; 8];
            local_prefix.copy_from_slice(&local_layered.world_hash[..8]);

            if local_u64 == remote_u64 && local_prefix == remote_prefix {
                self.verified_heartbeats.insert((remote, tick));
                self.stats.checksums_verified = self.stats.checksums_verified.saturating_add(1);
                self.events
                    .push(NetBridgeEvent::ChecksumVerified { tick, remote });
            } else if self.requested_desync_probes.insert((remote, tick)) {
                self.outbound.push((
                    remote,
                    NetBridgePacket::DesyncProbeRequest { from: local, tick },
                ));
                self.outbound.push((
                    remote,
                    NetBridgePacket::LayeredChecksumExchange {
                        from: local,
                        tick,
                        layered_hash: local_layered,
                    },
                ));
            }
        }

        if self.remote_layered_hashes.is_empty() {
            return Ok(());
        }

        let mut layered_entries = std::mem::take(&mut self.layered_reconcile_scratch);
        layered_entries.clear();
        for (&k, &v) in &self.remote_layered_hashes {
            layered_entries.push((k, v));
        }

        let result = (|| -> Result<(), NetBridgeError> {
            for &((remote, tick), remote_layered) in &layered_entries {
                if tick > self.committed_audit_tick {
                    continue;
                }
                if self.reported_desyncs.contains(&(remote, tick)) {
                    continue;
                }
                let Some(&local_layered) = self.local_world_hashes.get(&tick) else {
                    continue;
                };
                let diagnostic = local_layered.diagnose_against(&remote_layered);
                if !diagnostic.is_consistent() {
                    self.reported_desyncs.insert((remote, tick));
                    self.stats.desync_count = self.stats.desync_count.saturating_add(1);
                    let details = NetDesyncDetails {
                        detected_tick: tick,
                        remote_player: remote,
                        local_hash: local_layered,
                        remote_hash: remote_layered,
                        diagnostic,
                    };
                    self.events
                        .push(NetBridgeEvent::DesyncDetected(details.clone()));
                    if let Some(output_dir) = self.config.output_dir.clone() {
                        let artifact = self.export_desync_bundle(&details, &output_dir)?;
                        self.stats.bundles_exported = self.stats.bundles_exported.saturating_add(1);
                        self.events
                            .push(NetBridgeEvent::DesyncBundleExported(artifact));
                    }
                }
            }
            Ok(())
        })();

        layered_entries.clear();
        self.layered_reconcile_scratch = layered_entries;
        result
    }

    fn collect_remote_checkpoints(&self, desync: &NetDesyncDetails) -> Vec<ReplayCheckpoint> {
        let mut by_tick: BTreeMap<u64, LayeredWorldHash> = BTreeMap::new();
        for (&(player, tick), &layered) in &self.remote_layered_hashes {
            if player == desync.remote_player {
                by_tick.insert(tick, layered);
            }
        }
        for &(player, tick) in &self.verified_heartbeats {
            if player == desync.remote_player
                && let Some(&local_hash) = self.local_world_hashes.get(&tick)
            {
                by_tick.entry(tick).or_insert(local_hash);
            }
        }
        by_tick.insert(desync.detected_tick, desync.remote_hash);
        by_tick
            .into_iter()
            .map(|(tick, layered)| ReplayCheckpoint::layered(tick, layered))
            .collect()
    }

    fn prune_old_records(&mut self) {
        let keep_floor = self
            .committed_audit_tick
            .saturating_sub(u64::from(self.config.max_rollback_frames).saturating_add(4));
        if keep_floor <= 1 {
            return;
        }
        for peer in self.peers.values_mut() {
            peer.prune_below(keep_floor);
        }
        self.predicted_inputs
            .retain(|&(_, tick), _| tick >= keep_floor);
    }
}

#[must_use]
pub fn bisect_desync_between_timelines(
    local_timeline: &SnapshotTimeline,
    remote_timeline: &SnapshotTimeline,
) -> DesyncDiff {
    diff_snapshot_timelines(
        local_timeline,
        remote_timeline,
        DesyncSearchStrategy::Binary,
    )
}

pub fn bisect_desync_with_driver<D: TimeMachineDriver>(
    local_timeline: &SnapshotTimeline,
    local_checkpoints: &[ReplayCheckpoint],
    remote_checkpoints: &[ReplayCheckpoint],
    local_driver: &mut D,
    remote_hashes: &BTreeMap<u64, LayeredWorldHash>,
    local_replay: Option<&ReplayFile>,
) -> Result<Option<DesyncBisectionResult>, NetBridgeError> {
    let Some(bracket) = locate_divergence_bracket(local_checkpoints, remote_checkpoints)? else {
        return Ok(None);
    };

    let mut seek_error: Option<TimeMachineError> = None;
    let exact = bisect_divergent_tick(bracket.lo_tick, bracket.hi_tick, |tick| {
        let local_hash = match local_timeline.seek_to_tick(tick, local_driver) {
            Ok(outcome) => outcome.verified_hash,
            Err(err) => {
                if seek_error.is_none() {
                    seek_error = Some(err);
                }
                local_timeline.hash_at(tick).unwrap_or_default()
            }
        };
        let remote_hash = remote_hashes.get(&tick).copied().unwrap_or(local_hash);
        (local_hash, remote_hash)
    });

    if let Some(err) = seek_error {
        return Err(NetBridgeError::TimeMachine(err));
    }

    let Some(exact) = exact else {
        return Ok(None);
    };

    let timeline_diff = unbound_engine_core::diff_timelines(
        local_timeline.hash_timeline(),
        remote_hashes,
        DesyncSearchStrategy::Binary,
    );
    let repro_replay = match local_replay {
        Some(replay) => Some(replay.slice_default_repro_window(exact.tick)?),
        None => None,
    };

    Ok(Some(DesyncBisectionResult {
        bracket,
        exact,
        timeline_diff,
        repro_replay,
    }))
}

fn sanitize_path_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        String::from("session")
    } else {
        out
    }
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), NetBridgeError> {
    let tmp_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .map_or_else(
            || String::from("net-bridge.tmp"),
            |name| format!("{name}.tmp"),
        );
    let tmp_path = target.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(NetBridgeError::Io(format!(
            "failed to write temp file `{}`: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(NetBridgeError::Io(format!(
            "failed to atomically rename `{}` to `{}`: {err}",
            tmp_path.display(),
            target.display()
        )));
    }

    Ok(())
}

fn escape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_layered_hash_json(out: &mut String, indent: &str, hash: &LayeredWorldHash) {
    let _ = writeln!(out, "{{");
    let _ = writeln!(
        out,
        "{indent}  \"animation\": \"{}\",",
        hash_to_hex(&hash.animation_hash)
    );
    let _ = writeln!(
        out,
        "{indent}  \"ecs\": \"{}\",",
        hash_to_hex(&hash.ecs_hash)
    );
    let _ = writeln!(
        out,
        "{indent}  \"input\": \"{}\",",
        hash_to_hex(&hash.input_hash)
    );
    let _ = writeln!(
        out,
        "{indent}  \"nav\": \"{}\",",
        hash_to_hex(&hash.nav_hash)
    );
    let _ = writeln!(
        out,
        "{indent}  \"physics\": \"{}\",",
        hash_to_hex(&hash.physics_hash)
    );
    let _ = writeln!(
        out,
        "{indent}  \"rng_clock\": \"{}\",",
        hash_to_hex(&hash.rng_clock_hash)
    );
    let _ = writeln!(
        out,
        "{indent}  \"world_hash\": \"{}\"",
        hash_to_hex(&hash.world_hash)
    );
    let _ = write!(out, "{indent}}}");
}

fn render_desync_report_json(
    config: &NetBridgeConfig,
    stats: &NetBridgeStats,
    desync: &NetDesyncDetails,
) -> String {
    let mut out = String::new();
    let first_layer = desync
        .diagnostic
        .first_divergent
        .map_or("null".to_owned(), |layer| escape_json_str(layer.as_str()));
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"config\": {{");
    let _ = writeln!(
        out,
        "    \"checksum_interval_ticks\": {},",
        config.checksum_interval_ticks
    );
    let _ = writeln!(
        out,
        "    \"disconnect_timeout_ticks\": {},",
        config.disconnect_timeout_ticks
    );
    let _ = writeln!(
        out,
        "    \"frame_advantage_limit\": {},",
        config.frame_advantage_limit
    );
    let _ = writeln!(out, "    \"input_delay\": {},", config.input_delay);
    let _ = writeln!(out, "    \"local_player\": {},", config.local_player.0);
    let _ = writeln!(
        out,
        "    \"max_prediction_frames\": {},",
        config.max_prediction_frames
    );
    let _ = writeln!(
        out,
        "    \"max_rollback_frames\": {},",
        config.max_rollback_frames
    );
    let _ = writeln!(out, "    \"player_count\": {}", config.player_count);
    let _ = writeln!(out, "  }},");
    let _ = writeln!(out, "  \"detected_tick\": {},", desync.detected_tick);
    let _ = writeln!(
        out,
        "  \"diagnostic_report\": {},",
        escape_json_str(&desync.diagnostic.format_report())
    );
    let _ = writeln!(
        out,
        "  \"divergent_mask\": {},",
        desync.diagnostic.divergent_mask
    );
    let _ = writeln!(out, "  \"first_divergent_layer\": {first_layer},");
    let _ = write!(out, "  \"local_hash\": ");
    write_layered_hash_json(&mut out, "  ", &desync.local_hash);
    let _ = writeln!(out, ",");
    let _ = write!(out, "  \"remote_hash\": ");
    write_layered_hash_json(&mut out, "  ", &desync.remote_hash);
    let _ = writeln!(out, ",");
    let _ = writeln!(out, "  \"remote_player\": {},", desync.remote_player.0);
    let _ = writeln!(out, "  \"schema_version\": {NET_BRIDGE_SCHEMA_VERSION},");
    let _ = writeln!(
        out,
        "  \"session_id\": {},",
        escape_json_str(&config.session_id)
    );
    let _ = writeln!(out, "  \"stats\": {{");
    let _ = writeln!(
        out,
        "    \"checksums_verified\": {},",
        stats.checksums_verified
    );
    let _ = writeln!(
        out,
        "    \"committed_audit_tick\": {},",
        stats.committed_audit_tick
    );
    let _ = writeln!(out, "    \"confirmed_tick\": {},", stats.confirmed_tick);
    let _ = writeln!(out, "    \"current_tick\": {},", stats.current_tick);
    let _ = writeln!(out, "    \"desync_count\": {},", stats.desync_count);
    let _ = writeln!(
        out,
        "    \"max_rollback_depth\": {},",
        stats.max_rollback_depth
    );
    let _ = writeln!(
        out,
        "    \"resimulated_frames\": {},",
        stats.resimulated_frames
    );
    let _ = writeln!(out, "    \"rollback_count\": {},", stats.rollback_count);
    let _ = writeln!(out, "    \"stall_count\": {}", stats.stall_count);
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    out
}

fn render_remote_checksums_json(header: &ReplayHeader, checkpoints: &[ReplayCheckpoint]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"checkpoints\": [");
    for (idx, cp) in checkpoints.iter().enumerate() {
        let comma = if idx + 1 < checkpoints.len() { "," } else { "" };
        if let Some(layered) = cp.layered_hash {
            let _ = writeln!(out, "    {{");
            let _ = writeln!(
                out,
                "      \"animation\": \"{}\",",
                hash_to_hex(&layered.animation_hash)
            );
            let _ = writeln!(
                out,
                "      \"ecs\": \"{}\",",
                hash_to_hex(&layered.ecs_hash)
            );
            let _ = writeln!(
                out,
                "      \"input\": \"{}\",",
                hash_to_hex(&layered.input_hash)
            );
            let _ = writeln!(
                out,
                "      \"nav\": \"{}\",",
                hash_to_hex(&layered.nav_hash)
            );
            let _ = writeln!(
                out,
                "      \"physics\": \"{}\",",
                hash_to_hex(&layered.physics_hash)
            );
            let _ = writeln!(
                out,
                "      \"rng_clock\": \"{}\",",
                hash_to_hex(&layered.rng_clock_hash)
            );
            let _ = writeln!(out, "      \"tick\": {},", cp.tick);
            let _ = writeln!(
                out,
                "      \"world_hash\": \"{}\"",
                hash_to_hex(&layered.world_hash)
            );
            let _ = writeln!(out, "    }}{comma}");
        } else {
            let _ = writeln!(
                out,
                "    {{ \"tick\": {}, \"world_hash\": \"0x{:016x}\" }}{comma}",
                cp.tick, cp.world_hash
            );
        }
    }
    let _ = writeln!(out, "  ],");
    let _ = writeln!(
        out,
        "  \"engine_version\": {},",
        escape_json_str(&header.engine_version)
    );
    let _ = writeln!(out, "  \"format_version\": {},", header.format_version);
    if let Some(initial) = header.initial_layered_hash {
        let _ = write!(out, "  \"initial_layered_hash\": ");
        write_layered_hash_json(&mut out, "  ", &initial);
        let _ = writeln!(out, ",");
        let _ = writeln!(
            out,
            "  \"initial_world_hash\": \"{}\",",
            hash_to_hex(&initial.world_hash)
        );
    }
    let _ = writeln!(out, "  \"map_id\": {},", escape_json_str(&header.map_id));
    let _ = writeln!(out, "  \"schema_version\": {NET_BRIDGE_SCHEMA_VERSION},");
    let _ = writeln!(out, "  \"seed\": {},", header.seed);
    let _ = writeln!(out, "  \"tick_hz\": {}", header.tick_hz);
    let _ = writeln!(out, "}}");
    out
}
