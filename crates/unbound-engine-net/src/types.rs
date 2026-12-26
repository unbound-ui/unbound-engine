use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};

pub const MAX_PLAYER_INPUT_BYTES: usize = 64;
pub const MIN_PLAYER_COUNT: u8 = 2;
pub const MAX_PLAYER_COUNT: u8 = 8;
pub const MAX_ALLOWED_ROLLBACK_FRAMES: u8 = 32;
pub const MAX_ALLOWED_INPUT_DELAY: u8 = 8;
pub const DEFAULT_REDUNDANT_INPUT_WINDOW: u8 = 16;
pub const PPM_SCALE: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlayerHandle(pub u8);

impl PlayerHandle {
    #[must_use]
    pub const fn new(index: u8) -> Self {
        Self(index)
    }

    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Display for PlayerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "P{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    InputTooLarge {
        len: usize,
        max: usize,
    },
    UnknownPlayer {
        player: PlayerHandle,
        player_count: u8,
    },
    RollbackWindowExceeded {
        current_tick: u64,
        target_tick: u64,
        max_rollback_frames: u8,
    },
    MissingSnapshot {
        tick: u64,
    },
    CodecError {
        reason: String,
    },
    InvalidLinkProfile {
        field: &'static str,
        reason: String,
    },
    PacketSequenceOverflow,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid rollback config field `{field}`: {reason}")
            }
            Self::InputTooLarge { len, max } => {
                write!(f, "input payload size {len} exceeds maximum {max} bytes")
            }
            Self::UnknownPlayer {
                player,
                player_count,
            } => write!(
                f,
                "player handle {player} out of range for player_count={player_count}"
            ),
            Self::RollbackWindowExceeded {
                current_tick,
                target_tick,
                max_rollback_frames,
            } => write!(
                f,
                "rollback from tick {current_tick} to {target_tick} exceeds max_rollback_frames={max_rollback_frames}"
            ),
            Self::MissingSnapshot { tick } => {
                write!(f, "missing keyframe snapshot for tick {tick}")
            }
            Self::CodecError { reason } => write!(f, "net packet codec error: {reason}"),
            Self::InvalidLinkProfile { field, reason } => {
                write!(f, "invalid net link profile field `{field}`: {reason}")
            }
            Self::PacketSequenceOverflow => write!(f, "packet sequence counter overflowed u64"),
        }
    }
}

impl Error for NetError {}

#[derive(Clone, Copy)]
pub struct NetInputBytes {
    buf: [u8; MAX_PLAYER_INPUT_BYTES],
    len: u8,
}

impl Default for NetInputBytes {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for NetInputBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetInputBytes")
            .field("bytes", &self.as_slice())
            .finish()
    }
}

impl PartialEq for NetInputBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for NetInputBytes {}

impl PartialOrd for NetInputBytes {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NetInputBytes {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl Hash for NetInputBytes {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl NetInputBytes {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            buf: [0_u8; MAX_PLAYER_INPUT_BYTES],
            len: 0,
        }
    }

    pub fn new(bytes: Vec<u8>) -> Result<Self, NetError> {
        Self::from_slice(&bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() > MAX_PLAYER_INPUT_BYTES {
            return Err(NetError::InputTooLarge {
                len: bytes.len(),
                max: MAX_PLAYER_INPUT_BYTES,
            });
        }
        let mut buf = [0_u8; MAX_PLAYER_INPUT_BYTES];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            buf,
            len: bytes.len() as u8,
        })
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.as_slice().to_vec()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FrameInputSet {
    inputs: BTreeMap<PlayerHandle, NetInputBytes>,
}

impl FrameInputSet {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inputs: BTreeMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.inputs.clear();
    }

    pub fn insert(&mut self, player: PlayerHandle, input: NetInputBytes) {
        self.inputs.insert(player, input);
    }

    #[must_use]
    pub fn get(&self, player: PlayerHandle) -> Option<&NetInputBytes> {
        self.inputs.get(&player)
    }

    #[must_use]
    pub fn players(&self) -> &BTreeMap<PlayerHandle, NetInputBytes> {
        &self.inputs
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inputs.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty()
    }

    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let mut total = 1_usize;
        for input in self.inputs.values() {
            total += 2 + input.len();
        }
        total
    }

    pub fn encode_deterministic_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.reserve(self.encoded_len());
        out.push(self.inputs.len() as u8);
        for (&player, input) in &self.inputs {
            out.push(player.0);
            out.push(input.len() as u8);
            out.extend_from_slice(input.as_slice());
        }
    }

    #[must_use]
    pub fn encode_deterministic(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_deterministic_into(&mut out);
        out
    }

    pub fn decode_deterministic_into(bytes: &[u8], target: &mut Self) -> Result<(), NetError> {
        if bytes.is_empty() {
            return Err(NetError::CodecError {
                reason: "empty frame input buffer".to_string(),
            });
        }
        let count = usize::from(bytes[0]);

        // Validate structure before mutating `target` so errors leave `target` untouched
        // and steady-state decodes overwrite existing map entries without node reallocations.
        let mut offset = 1;
        let mut prev_player: Option<u8> = None;
        for _ in 0..count {
            if offset + 2 > bytes.len() {
                return Err(NetError::CodecError {
                    reason: "truncated frame input entry header".to_string(),
                });
            }
            let player_id = bytes[offset];
            let payload_len = usize::from(bytes[offset + 1]);
            offset += 2;

            if let Some(prev) = prev_player
                && player_id <= prev
            {
                return Err(NetError::CodecError {
                    reason: "frame input players must be strictly ascending".to_string(),
                });
            }
            prev_player = Some(player_id);

            if payload_len > MAX_PLAYER_INPUT_BYTES {
                return Err(NetError::InputTooLarge {
                    len: payload_len,
                    max: MAX_PLAYER_INPUT_BYTES,
                });
            }
            if offset + payload_len > bytes.len() {
                return Err(NetError::CodecError {
                    reason: "truncated frame input payload".to_string(),
                });
            }
            offset += payload_len;
        }
        if offset != bytes.len() {
            return Err(NetError::CodecError {
                reason: "trailing bytes after frame input set".to_string(),
            });
        }

        let mut seen = [false; 256];
        let mut write_offset = 1;
        for _ in 0..count {
            let player_id = bytes[write_offset];
            let payload_len = usize::from(bytes[write_offset + 1]);
            write_offset += 2;
            let payload =
                NetInputBytes::from_slice(&bytes[write_offset..write_offset + payload_len])?;
            write_offset += payload_len;
            seen[usize::from(player_id)] = true;
            if let Some(existing) = target.inputs.get_mut(&PlayerHandle(player_id)) {
                *existing = payload;
            } else {
                target.inputs.insert(PlayerHandle(player_id), payload);
            }
        }
        if target.inputs.len() != count {
            target.inputs.retain(|p, _| seen[usize::from(p.0)]);
        }
        Ok(())
    }

    pub fn decode_deterministic(bytes: &[u8]) -> Result<Self, NetError> {
        let mut set = Self::new();
        Self::decode_deterministic_into(bytes, &mut set)?;
        Ok(set)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackConfig {
    pub player_count: u8,
    pub local_player: PlayerHandle,
    pub max_rollback_frames: u8,
    pub input_delay: u8,
    pub max_prediction_frames: u8,
    pub checksum_interval_ticks: u64,
    pub disconnect_timeout_ticks: u64,
    pub frame_advantage_limit: u8,
    pub redundant_input_window: u8,
}

impl RollbackConfig {
    pub fn validate(&self) -> Result<(), NetError> {
        if !(MIN_PLAYER_COUNT..=MAX_PLAYER_COUNT).contains(&self.player_count) {
            return Err(NetError::InvalidConfig {
                field: "player_count",
                reason: format!(
                    "must be in {MIN_PLAYER_COUNT}..={MAX_PLAYER_COUNT}, got {}",
                    self.player_count
                ),
            });
        }
        if self.local_player.0 >= self.player_count {
            return Err(NetError::InvalidConfig {
                field: "local_player",
                reason: format!(
                    "must be < player_count ({}), got {}",
                    self.player_count, self.local_player.0
                ),
            });
        }
        if !(1..=MAX_ALLOWED_ROLLBACK_FRAMES).contains(&self.max_rollback_frames) {
            return Err(NetError::InvalidConfig {
                field: "max_rollback_frames",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_ROLLBACK_FRAMES}, got {}",
                    self.max_rollback_frames
                ),
            });
        }
        if self.input_delay > MAX_ALLOWED_INPUT_DELAY {
            return Err(NetError::InvalidConfig {
                field: "input_delay",
                reason: format!(
                    "must be in 0..={MAX_ALLOWED_INPUT_DELAY}, got {}",
                    self.input_delay
                ),
            });
        }
        if !(1..=self.max_rollback_frames).contains(&self.max_prediction_frames) {
            return Err(NetError::InvalidConfig {
                field: "max_prediction_frames",
                reason: format!(
                    "must be in 1..={}, got {}",
                    self.max_rollback_frames, self.max_prediction_frames
                ),
            });
        }
        if self.checksum_interval_ticks == 0 {
            return Err(NetError::InvalidConfig {
                field: "checksum_interval_ticks",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.disconnect_timeout_ticks == 0
            || self.disconnect_timeout_ticks < u64::from(self.max_rollback_frames)
        {
            return Err(NetError::InvalidConfig {
                field: "disconnect_timeout_ticks",
                reason: format!(
                    "must be >= max_rollback_frames ({}), got {}",
                    self.max_rollback_frames, self.disconnect_timeout_ticks
                ),
            });
        }
        if self.frame_advantage_limit == 0 {
            return Err(NetError::InvalidConfig {
                field: "frame_advantage_limit",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.redundant_input_window == 0 {
            return Err(NetError::InvalidConfig {
                field: "redundant_input_window",
                reason: "must be >= 1".to_string(),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn snapshot_ring_capacity(&self) -> usize {
        usize::from(self.max_rollback_frames) + 1
    }

    #[must_use]
    pub fn remote_players(&self) -> Vec<PlayerHandle> {
        (0..self.player_count)
            .filter(|&id| id != self.local_player.0)
            .map(PlayerHandle)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FrameInputSet, MAX_PLAYER_INPUT_BYTES, NetError, NetInputBytes, PlayerHandle,
        RollbackConfig,
    };

    fn sample_config() -> RollbackConfig {
        RollbackConfig {
            player_count: 2,
            local_player: PlayerHandle(0),
            max_rollback_frames: 8,
            input_delay: 2,
            max_prediction_frames: 8,
            checksum_interval_ticks: 15,
            disconnect_timeout_ticks: 180,
            frame_advantage_limit: 4,
            redundant_input_window: 16,
        }
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        assert!(sample_config().validate().is_ok());

        let mut bad_players = sample_config();
        bad_players.player_count = 1;
        assert!(matches!(
            bad_players.validate(),
            Err(NetError::InvalidConfig {
                field: "player_count",
                ..
            })
        ));

        let mut bad_local = sample_config();
        bad_local.local_player = PlayerHandle(2);
        assert!(matches!(
            bad_local.validate(),
            Err(NetError::InvalidConfig {
                field: "local_player",
                ..
            })
        ));

        let mut bad_pred = sample_config();
        bad_pred.max_prediction_frames = 9;
        assert!(matches!(
            bad_pred.validate(),
            Err(NetError::InvalidConfig {
                field: "max_prediction_frames",
                ..
            })
        ));

        let mut bad_timeout = sample_config();
        bad_timeout.disconnect_timeout_ticks = 4;
        assert!(matches!(
            bad_timeout.validate(),
            Err(NetError::InvalidConfig {
                field: "disconnect_timeout_ticks",
                ..
            })
        ));
    }

    #[test]
    fn input_bytes_enforces_max_len_and_frame_set_roundtrips() {
        let oversized = vec![0_u8; MAX_PLAYER_INPUT_BYTES + 1];
        assert!(matches!(
            NetInputBytes::new(oversized),
            Err(NetError::InputTooLarge { .. })
        ));

        let mut set = FrameInputSet::new();
        set.insert(PlayerHandle(1), NetInputBytes::from_slice(&[9, 8]).unwrap());
        set.insert(
            PlayerHandle(0),
            NetInputBytes::from_slice(&[1, 2, 3]).unwrap(),
        );

        let encoded = set.encode_deterministic();
        let mut reused = Vec::with_capacity(64);
        set.encode_deterministic_into(&mut reused);
        assert_eq!(encoded, reused);

        let decoded = FrameInputSet::decode_deterministic(&encoded).unwrap();
        assert_eq!(set, decoded);
        assert_eq!(encoded[1], 0);

        let mut target = FrameInputSet::new();
        FrameInputSet::decode_deterministic_into(&encoded, &mut target).unwrap();
        assert_eq!(set, target);
    }
}
