use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_engine_core::pie::PieParticipant;

pub const RADIAL_STICK_FLICK_DETECTOR_HASH_DOMAIN: &str =
    "unbound.input.radial_stick_flick_detector.v1";

const OCTANT_TAN_22_5_NUM: u128 = 4_142;
const OCTANT_TAN_22_5_DEN: u128 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StickChannelId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OctantDirection {
    East,
    NorthEast,
    North,
    NorthWest,
    West,
    SouthWest,
    South,
    SouthEast,
}

impl OctantDirection {
    const fn tag(self) -> u32 {
        match self {
            Self::East => 1,
            Self::NorthEast => 2,
            Self::North => 3,
            Self::NorthWest => 4,
            Self::West => 5,
            Self::SouthWest => 6,
            Self::South => 7,
            Self::SouthEast => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickFlickError {
    InvalidConfig,
}

impl fmt::Display for StickFlickError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("invalid stick flick configuration"),
        }
    }
}

impl std::error::Error for StickFlickError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StickFlickConfig {
    pub neutral_radius: i32,
    pub outer_threshold: i32,
    pub max_flick_window_ms: u32,
    pub double_tap_window_ms: u32,
    pub rearm_cooldown_ms: u32,
}

impl StickFlickConfig {
    pub const fn validate(self) -> Result<(), StickFlickError> {
        if self.neutral_radius < 0
            || self.outer_threshold <= self.neutral_radius
            || self.max_flick_window_ms == 0
        {
            return Err(StickFlickError::InvalidConfig);
        }
        Ok(())
    }

    fn neutral_radius_sq(self) -> u128 {
        let r = i128::from(self.neutral_radius);
        (r * r).unsigned_abs()
    }

    fn outer_threshold_sq(self) -> u128 {
        let r = i128::from(self.outer_threshold);
        (r * r).unsigned_abs()
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_i32(self.neutral_radius);
        hasher.write_i32(self.outer_threshold);
        hasher.write_u32(self.max_flick_window_ms);
        hasher.write_u32(self.double_tap_window_ms);
        hasher.write_u32(self.rearm_cooldown_ms);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StickSample {
    pub x: i32,
    pub y: i32,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickFlickEvent {
    SingleFlick {
        channel: StickChannelId,
        direction: OctantDirection,
        peak_mag: u32,
        elapsed_ms: u32,
    },
    DoubleTapFlick {
        channel: StickChannelId,
        direction: OctantDirection,
        gap_ms: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StickPhase {
    WaitNeutral,
    Neutral,
    LeavingNeutral,
    TriggeredWaitNeutral,
    Cooldown,
}

impl StickPhase {
    const fn tag(self) -> u32 {
        match self {
            Self::WaitNeutral => 1,
            Self::Neutral => 2,
            Self::LeavingNeutral => 3,
            Self::TriggeredWaitNeutral => 4,
            Self::Cooldown => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChannelRuntimeState {
    phase: StickPhase,
    last_sample_ts: Option<u64>,
    last_neutral_ts: Option<u64>,
    leave_neutral_ts: Option<u64>,
    last_flick_direction: Option<OctantDirection>,
    pending_double_tap_direction: Option<OctantDirection>,
    pending_double_tap_ts: Option<u64>,
    cooldown_until_ms: u64,
}

impl Default for ChannelRuntimeState {
    fn default() -> Self {
        Self {
            phase: StickPhase::WaitNeutral,
            last_sample_ts: None,
            last_neutral_ts: None,
            leave_neutral_ts: None,
            last_flick_direction: None,
            pending_double_tap_direction: None,
            pending_double_tap_ts: None,
            cooldown_until_ms: 0,
        }
    }
}

impl ChannelRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.phase.tag());
        write_opt_u64(hasher, self.last_sample_ts);
        write_opt_u64(hasher, self.last_neutral_ts);
        write_opt_u64(hasher, self.leave_neutral_ts);
        write_opt_direction(hasher, self.last_flick_direction);
        write_opt_direction(hasher, self.pending_double_tap_direction);
        write_opt_u64(hasher, self.pending_double_tap_ts);
        hasher.write_u64(self.cooldown_until_ms);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DetectorPieSnapshot {
    default_config: StickFlickConfig,
    channel_configs: BTreeMap<StickChannelId, StickFlickConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadialStickFlickDetector {
    default_config: StickFlickConfig,
    channel_configs: BTreeMap<StickChannelId, StickFlickConfig>,
    channel_states: BTreeMap<StickChannelId, ChannelRuntimeState>,
    trigger_count: u64,
    pie_snapshot: Option<DetectorPieSnapshot>,
}

impl RadialStickFlickDetector {
    pub fn new(default_config: StickFlickConfig) -> Result<Self, StickFlickError> {
        default_config.validate()?;
        Ok(Self {
            default_config,
            channel_configs: BTreeMap::new(),
            channel_states: BTreeMap::new(),
            trigger_count: 0,
            pie_snapshot: None,
        })
    }

    pub fn configure_channel(
        &mut self,
        channel: StickChannelId,
        config: StickFlickConfig,
    ) -> Result<(), StickFlickError> {
        config.validate()?;
        self.channel_configs.insert(channel, config);
        Ok(())
    }

    pub fn remove_channel(&mut self, channel: StickChannelId) -> bool {
        let removed_config = self.channel_configs.remove(&channel).is_some();
        let removed_state = self.channel_states.remove(&channel).is_some();
        removed_config || removed_state
    }

    pub fn push_sample(
        &mut self,
        channel: StickChannelId,
        sample: StickSample,
    ) -> Option<StickFlickEvent> {
        let config = self
            .channel_configs
            .get(&channel)
            .copied()
            .unwrap_or(self.default_config);
        let state = self.channel_states.entry(channel).or_default();

        if let Some(prev_ts) = state.last_sample_ts
            && sample.timestamp_ms < prev_ts
        {
            return None;
        }
        state.last_sample_ts = Some(sample.timestamp_ms);

        let mag_sq = magnitude_sq_u128(sample.x, sample.y);
        let is_neutral = mag_sq <= config.neutral_radius_sq();
        let is_outer = mag_sq >= config.outer_threshold_sq();

        if state.phase == StickPhase::Cooldown && sample.timestamp_ms >= state.cooldown_until_ms {
            state.phase = StickPhase::Neutral;
        }

        match state.phase {
            StickPhase::WaitNeutral => {
                if is_neutral {
                    state.phase = StickPhase::Neutral;
                    state.last_neutral_ts = Some(sample.timestamp_ms);
                    state.leave_neutral_ts = None;
                }
                None
            }
            StickPhase::TriggeredWaitNeutral => {
                if is_neutral {
                    state.last_neutral_ts = Some(sample.timestamp_ms);
                    state.leave_neutral_ts = None;
                    if sample.timestamp_ms >= state.cooldown_until_ms {
                        state.phase = StickPhase::Neutral;
                    } else {
                        state.phase = StickPhase::Cooldown;
                    }
                }
                None
            }
            StickPhase::Cooldown => {
                if is_neutral {
                    state.last_neutral_ts = Some(sample.timestamp_ms);
                } else {
                    state.phase = StickPhase::TriggeredWaitNeutral;
                    state.leave_neutral_ts = None;
                }
                None
            }
            StickPhase::Neutral => {
                if is_neutral {
                    state.last_neutral_ts = Some(sample.timestamp_ms);
                    return None;
                }
                if is_outer {
                    let origin_ts = state.last_neutral_ts.unwrap_or(sample.timestamp_ms);
                    let elapsed_u64 = sample.timestamp_ms.saturating_sub(origin_ts);
                    if elapsed_u64 <= u64::from(config.max_flick_window_ms) {
                        let event =
                            emit_flick_event(channel, sample, mag_sq, elapsed_u64, config, state);
                        self.trigger_count = self.trigger_count.saturating_add(1);
                        return Some(event);
                    }
                    state.phase = StickPhase::WaitNeutral;
                    state.leave_neutral_ts = None;
                    return None;
                }
                state.phase = StickPhase::LeavingNeutral;
                state.leave_neutral_ts = Some(sample.timestamp_ms);
                None
            }
            StickPhase::LeavingNeutral => {
                if is_neutral {
                    state.phase = StickPhase::Neutral;
                    state.last_neutral_ts = Some(sample.timestamp_ms);
                    state.leave_neutral_ts = None;
                    return None;
                }
                let origin_ts = state.leave_neutral_ts.unwrap_or(sample.timestamp_ms);
                let elapsed_u64 = sample.timestamp_ms.saturating_sub(origin_ts);
                if elapsed_u64 > u64::from(config.max_flick_window_ms) {
                    state.phase = StickPhase::WaitNeutral;
                    state.leave_neutral_ts = None;
                    return None;
                }
                if is_outer {
                    let event =
                        emit_flick_event(channel, sample, mag_sq, elapsed_u64, config, state);
                    self.trigger_count = self.trigger_count.saturating_add(1);
                    return Some(event);
                }
                None
            }
        }
    }

    pub fn push_batch(
        &mut self,
        samples: &[(StickChannelId, StickSample)],
    ) -> Vec<StickFlickEvent> {
        let mut events = Vec::new();
        for &(channel, sample) in samples {
            if let Some(event) = self.push_sample(channel, sample) {
                events.push(event);
            }
        }
        events
    }

    #[must_use]
    pub fn last_flick_direction(&self, channel: StickChannelId) -> Option<OctantDirection> {
        self.channel_states
            .get(&channel)
            .and_then(|state| state.last_flick_direction)
    }

    #[must_use]
    pub const fn trigger_count(&self) -> u64 {
        self.trigger_count
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(RADIAL_STICK_FLICK_DETECTOR_HASH_DOMAIN);
        self.default_config.write_blake3(hasher);
        hasher.write_u64(self.trigger_count);

        hasher.write_u64(self.channel_configs.len() as u64);
        for (&channel, &config) in &self.channel_configs {
            hasher.write_u32(channel.0);
            config.write_blake3(hasher);
        }

        hasher.write_u64(self.channel_states.len() as u64);
        for (&channel, state) in &self.channel_states {
            hasher.write_u32(channel.0);
            state.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.channel_states.clear();
        self.trigger_count = 0;
    }
}

impl PieParticipant for RadialStickFlickDetector {
    fn participant_name(&self) -> &'static str {
        "radial_stick_flick_detector"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(DetectorPieSnapshot {
            default_config: self.default_config,
            channel_configs: self.channel_configs.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.default_config = snapshot.default_config;
            self.channel_configs = snapshot.channel_configs;
        }
        self.reset_for_pie();
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn emit_flick_event(
    channel: StickChannelId,
    sample: StickSample,
    mag_sq: u128,
    elapsed_u64: u64,
    config: StickFlickConfig,
    state: &mut ChannelRuntimeState,
) -> StickFlickEvent {
    let direction = classify_octant(sample.x, sample.y);
    let peak_mag = u32::try_from(isqrt_u128(mag_sq)).unwrap_or(u32::MAX);
    let elapsed_ms = u32::try_from(elapsed_u64).unwrap_or(u32::MAX);

    state.last_flick_direction = Some(direction);
    state.phase = StickPhase::TriggeredWaitNeutral;
    state.leave_neutral_ts = None;
    state.cooldown_until_ms = sample
        .timestamp_ms
        .saturating_add(u64::from(config.rearm_cooldown_ms));

    if let (Some(prev_dir), Some(prev_ts)) = (
        state.pending_double_tap_direction,
        state.pending_double_tap_ts,
    ) && prev_dir == direction
    {
        let gap_u64 = sample.timestamp_ms.saturating_sub(prev_ts);
        if gap_u64 <= u64::from(config.double_tap_window_ms) {
            state.pending_double_tap_direction = None;
            state.pending_double_tap_ts = None;
            return StickFlickEvent::DoubleTapFlick {
                channel,
                direction,
                gap_ms: u32::try_from(gap_u64).unwrap_or(u32::MAX),
            };
        }
    }

    state.pending_double_tap_direction = Some(direction);
    state.pending_double_tap_ts = Some(sample.timestamp_ms);
    StickFlickEvent::SingleFlick {
        channel,
        direction,
        peak_mag,
        elapsed_ms,
    }
}

fn magnitude_sq_u128(x: i32, y: i32) -> u128 {
    let dx = i128::from(x);
    let dy = i128::from(y);
    (dx * dx + dy * dy).unsigned_abs()
}

fn classify_octant(x: i32, y: i32) -> OctantDirection {
    let ax = i128::from(x).unsigned_abs();
    let ay = i128::from(y).unsigned_abs();

    if ay * OCTANT_TAN_22_5_DEN <= ax * OCTANT_TAN_22_5_NUM {
        if x >= 0 {
            OctantDirection::East
        } else {
            OctantDirection::West
        }
    } else if ax * OCTANT_TAN_22_5_DEN <= ay * OCTANT_TAN_22_5_NUM {
        if y >= 0 {
            OctantDirection::North
        } else {
            OctantDirection::South
        }
    } else {
        match (x >= 0, y >= 0) {
            (true, true) => OctantDirection::NorthEast,
            (false, true) => OctantDirection::NorthWest,
            (false, false) => OctantDirection::SouthWest,
            (true, false) => OctantDirection::SouthEast,
        }
    }
}

fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => {
            hasher.write_bool(false);
        }
    }
}

fn write_opt_direction(hasher: &mut Blake3Hasher, value: Option<OctantDirection>) {
    match value {
        Some(dir) => {
            hasher.write_bool(true);
            hasher.write_u32(dir.tag());
        }
        None => {
            hasher.write_bool(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_cfg() -> StickFlickConfig {
        StickFlickConfig {
            neutral_radius: 2_000,
            outer_threshold: 8_000,
            max_flick_window_ms: 120,
            double_tap_window_ms: 250,
            rearm_cooldown_ms: 40,
        }
    }

    #[test]
    fn rejects_invalid_configurations() {
        let negative_neutral = StickFlickConfig {
            neutral_radius: -1,
            ..default_cfg()
        };
        assert_eq!(
            RadialStickFlickDetector::new(negative_neutral),
            Err(StickFlickError::InvalidConfig)
        );

        let equal_thresholds = StickFlickConfig {
            neutral_radius: 5_000,
            outer_threshold: 5_000,
            ..default_cfg()
        };
        assert_eq!(
            RadialStickFlickDetector::new(equal_thresholds),
            Err(StickFlickError::InvalidConfig)
        );

        let zero_window = StickFlickConfig {
            max_flick_window_ms: 0,
            ..default_cfg()
        };
        assert_eq!(
            RadialStickFlickDetector::new(zero_window),
            Err(StickFlickError::InvalidConfig)
        );

        let mut det =
            RadialStickFlickDetector::new(default_cfg()).unwrap_or_else(|_| unreachable!());
        assert_eq!(
            det.configure_channel(StickChannelId(1), zero_window),
            Err(StickFlickError::InvalidConfig)
        );
    }

    #[test]
    fn classifies_all_eight_octants_without_floating_point() {
        assert_eq!(classify_octant(10_000, 0), OctantDirection::East);
        assert_eq!(classify_octant(10_000, 4_142), OctantDirection::East);
        assert_eq!(classify_octant(10_000, 4_143), OctantDirection::NorthEast);
        assert_eq!(classify_octant(7_071, 7_071), OctantDirection::NorthEast);
        assert_eq!(classify_octant(4_142, 10_000), OctantDirection::North);
        assert_eq!(classify_octant(0, 10_000), OctantDirection::North);
        assert_eq!(classify_octant(-7_071, 7_071), OctantDirection::NorthWest);
        assert_eq!(classify_octant(-10_000, 0), OctantDirection::West);
        assert_eq!(classify_octant(-7_071, -7_071), OctantDirection::SouthWest);
        assert_eq!(classify_octant(0, -10_000), OctantDirection::South);
        assert_eq!(classify_octant(7_071, -7_071), OctantDirection::SouthEast);

        assert_eq!(
            classify_octant(i32::MAX, i32::MAX),
            OctantDirection::NorthEast
        );
        assert_eq!(
            classify_octant(i32::MIN, i32::MIN),
            OctantDirection::SouthWest
        );
        assert_eq!(classify_octant(i32::MIN, 0), OctantDirection::West);
        assert_eq!(classify_octant(0, i32::MIN), OctantDirection::South);
    }

    #[test]
    fn detects_single_flick_and_blocks_slow_push() {
        let mut det =
            RadialStickFlickDetector::new(default_cfg()).unwrap_or_else(|_| unreachable!());
        let ch = StickChannelId(0);

        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 0
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 4_500,
                    y: 0,
                    timestamp_ms: 10
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 60
                }
            ),
            Some(StickFlickEvent::SingleFlick {
                channel: ch,
                direction: OctantDirection::East,
                peak_mag: 9_000,
                elapsed_ms: 50,
            })
        );
        assert_eq!(det.last_flick_direction(ch), Some(OctantDirection::East));

        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 200
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 4_500,
                    y: 0,
                    timestamp_ms: 210
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 350
                }
            ),
            None
        );
    }

    #[test]
    fn detects_double_tap_and_prevents_triple_tap_false_positive() {
        let mut det =
            RadialStickFlickDetector::new(default_cfg()).unwrap_or_else(|_| unreachable!());
        let ch = StickChannelId(1);

        let batch = [
            (
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 0,
                },
            ),
            (
                ch,
                StickSample {
                    x: 0,
                    y: 9_000,
                    timestamp_ms: 30,
                },
            ),
            (
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 60,
                },
            ),
            (
                ch,
                StickSample {
                    x: 0,
                    y: 9_500,
                    timestamp_ms: 110,
                },
            ),
            (
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 140,
                },
            ),
            (
                ch,
                StickSample {
                    x: 0,
                    y: 9_200,
                    timestamp_ms: 190,
                },
            ),
        ];

        let events = det.push_batch(&batch);
        assert_eq!(
            events,
            vec![
                StickFlickEvent::SingleFlick {
                    channel: ch,
                    direction: OctantDirection::North,
                    peak_mag: 9_000,
                    elapsed_ms: 30,
                },
                StickFlickEvent::DoubleTapFlick {
                    channel: ch,
                    direction: OctantDirection::North,
                    gap_ms: 80,
                },
                StickFlickEvent::SingleFlick {
                    channel: ch,
                    direction: OctantDirection::North,
                    peak_mag: 9_200,
                    elapsed_ms: 50,
                },
            ]
        );
    }

    #[test]
    fn enforces_rearm_cooldown_and_neutral_return() {
        let mut det =
            RadialStickFlickDetector::new(default_cfg()).unwrap_or_else(|_| unreachable!());
        let ch = StickChannelId(2);

        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 0
                }
            ),
            None
        );
        assert!(matches!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 20
                }
            ),
            Some(StickFlickEvent::SingleFlick { .. })
        ));
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_500,
                    y: 0,
                    timestamp_ms: 100
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 110
                }
            ),
            None
        );
        assert!(matches!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 130
                }
            ),
            Some(StickFlickEvent::DoubleTapFlick { .. })
        ));

        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 140
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 150
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 200
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 210
                }
            ),
            None
        );
        assert!(matches!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 230
                }
            ),
            Some(StickFlickEvent::SingleFlick { .. })
        ));
    }

    #[test]
    fn handles_timestamp_regression_and_extreme_coordinates_without_panic() {
        let mut det =
            RadialStickFlickDetector::new(default_cfg()).unwrap_or_else(|_| unreachable!());
        let ch = StickChannelId(3);

        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 0,
                    y: 0,
                    timestamp_ms: 500
                }
            ),
            None
        );
        assert_eq!(
            det.push_sample(
                ch,
                StickSample {
                    x: 9_000,
                    y: 0,
                    timestamp_ms: 400
                }
            ),
            None
        );

        let extreme = det.push_sample(
            ch,
            StickSample {
                x: i32::MIN,
                y: i32::MIN,
                timestamp_ms: 520,
            },
        );
        assert_eq!(
            extreme,
            Some(StickFlickEvent::SingleFlick {
                channel: ch,
                direction: OctantDirection::SouthWest,
                peak_mag: 3_037_000_499,
                elapsed_ms: 20,
            })
        );
    }

    #[test]
    fn reset_for_pie_restores_initial_state_hash() {
        let baseline =
            RadialStickFlickDetector::new(default_cfg()).unwrap_or_else(|_| unreachable!());
        let mut active =
            RadialStickFlickDetector::new(default_cfg()).unwrap_or_else(|_| unreachable!());
        let ch = StickChannelId(4);

        let _ = active.push_sample(
            ch,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 0,
            },
        );
        let _ = active.push_sample(
            ch,
            StickSample {
                x: 9_000,
                y: 0,
                timestamp_ms: 20,
            },
        );
        assert_ne!(active.state_hash(), baseline.state_hash());
        assert_eq!(active.trigger_count(), 1);

        active.reset_for_pie();
        assert_eq!(active.trigger_count(), 0);
        assert_eq!(active.last_flick_direction(ch), None);
        assert_eq!(active.state_hash(), baseline.state_hash());
    }
}
