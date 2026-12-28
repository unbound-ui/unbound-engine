use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::types::{MAX_ALLOWED_INPUT_DELAY, PPM_SCALE, PlayerHandle};

pub const PREDICTION_WINDOW_HASH_DOMAIN: &[u8] = b"unbound-engine-net::prediction_window::v1";
pub const DEFAULT_PREDICTION_TICK_DURATION_US: u64 = 16_667;
pub const MAX_ALLOWED_PREDICTION_TICK_DURATION_US: u64 = 1_000_000;
pub const DEFAULT_MAX_PREDICTION_FRAMES: u8 = 8;
pub const MAX_ALLOWED_PREDICTION_FRAMES: u8 = 32;
pub const DEFAULT_PREDICTION_WINDOW_SIZE: usize = 16;
pub const MIN_PREDICTION_WINDOW_SIZE: usize = 3;
pub const MAX_PREDICTION_WINDOW_SIZE: usize = 128;
pub const DEFAULT_INCREASE_HYSTERESIS_US: u64 = 4_000;
pub const DEFAULT_DECREASE_HYSTERESIS_US: u64 = 8_000;
pub const DEFAULT_INCREASE_HOLD_TICKS: u32 = 4;
pub const DEFAULT_DECREASE_HOLD_TICKS: u32 = 16;
pub const DEFAULT_ADVANTAGE_EWMA_ALPHA_PPM: u32 = 250_000;
pub const FRAME_ADVANTAGE_MILLI_SCALE: i64 = 1_000;
pub const DEFAULT_HOLD_ADVANTAGE_THRESHOLD_MILLI: i64 = 1_500;
pub const DEFAULT_FAST_FORWARD_ADVANTAGE_THRESHOLD_MILLI: i64 = 1_500;
pub const DEFAULT_PACING_COOLDOWN_TICKS: u32 = 4;
pub const MAX_ALLOWED_RTT_US: u64 = 10_000_000;
pub const MAX_ALLOWED_JITTER_US: u64 = 5_000_000;
pub const MAX_ALLOWED_FRAME_ADVANTAGE: i32 = 1_000;
pub const DEFAULT_MAX_TRACKED_PEERS: usize = 8;
pub const MAX_TRACKED_PEERS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PredictionWindowError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    InvalidSample {
        field: &'static str,
        reason: String,
    },
    PeerCapacityExceeded {
        peer: PlayerHandle,
        max_tracked_peers: usize,
    },
    NonMonotonicTick {
        previous_tick: u64,
        provided_tick: u64,
    },
    PredictionWindowExhausted {
        local_tick: u64,
        confirmed_tick: u64,
        prediction_depth: u64,
        max_prediction_frames: u8,
        bottleneck_peer: PlayerHandle,
    },
}

impl fmt::Display for PredictionWindowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid prediction window config field `{field}`: {reason}"
                )
            }
            Self::InvalidSample { field, reason } => {
                write!(
                    f,
                    "invalid prediction window sample field `{field}`: {reason}"
                )
            }
            Self::PeerCapacityExceeded {
                peer,
                max_tracked_peers,
            } => write!(
                f,
                "cannot track peer {peer}: max_tracked_peers={max_tracked_peers} reached"
            ),
            Self::NonMonotonicTick {
                previous_tick,
                provided_tick,
            } => write!(
                f,
                "non-monotonic local tick {provided_tick} (previous={previous_tick})"
            ),
            Self::PredictionWindowExhausted {
                local_tick,
                confirmed_tick,
                prediction_depth,
                max_prediction_frames,
                bottleneck_peer,
            } => write!(
                f,
                "prediction window exhausted at local_tick={local_tick} (confirmed_tick={confirmed_tick}, depth={prediction_depth}, max={max_prediction_frames}, bottleneck={bottleneck_peer})"
            ),
        }
    }
}

impl Error for PredictionWindowError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacingAction {
    #[default]
    Advance,
    HoldOneTick,
    FastForward,
}

impl PacingAction {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Advance => 0,
            Self::HoldOneTick => 1,
            Self::FastForward => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredictionWindowConfig {
    pub tick_duration_us: u64,
    pub min_input_delay_frames: u8,
    pub max_input_delay_frames: u8,
    pub initial_input_delay_frames: u8,
    pub max_prediction_frames: u8,
    pub sample_window_size: usize,
    pub increase_hysteresis_us: u64,
    pub decrease_hysteresis_us: u64,
    pub increase_hold_ticks: u32,
    pub decrease_hold_ticks: u32,
    pub advantage_ewma_alpha_ppm: u32,
    pub hold_advantage_threshold_milli: i64,
    pub fast_forward_advantage_threshold_milli: i64,
    pub pacing_cooldown_ticks: u32,
    pub max_tracked_peers: usize,
}

impl Default for PredictionWindowConfig {
    fn default() -> Self {
        Self {
            tick_duration_us: DEFAULT_PREDICTION_TICK_DURATION_US,
            min_input_delay_frames: 0,
            max_input_delay_frames: 6,
            initial_input_delay_frames: 2,
            max_prediction_frames: DEFAULT_MAX_PREDICTION_FRAMES,
            sample_window_size: DEFAULT_PREDICTION_WINDOW_SIZE,
            increase_hysteresis_us: DEFAULT_INCREASE_HYSTERESIS_US,
            decrease_hysteresis_us: DEFAULT_DECREASE_HYSTERESIS_US,
            increase_hold_ticks: DEFAULT_INCREASE_HOLD_TICKS,
            decrease_hold_ticks: DEFAULT_DECREASE_HOLD_TICKS,
            advantage_ewma_alpha_ppm: DEFAULT_ADVANTAGE_EWMA_ALPHA_PPM,
            hold_advantage_threshold_milli: DEFAULT_HOLD_ADVANTAGE_THRESHOLD_MILLI,
            fast_forward_advantage_threshold_milli: DEFAULT_FAST_FORWARD_ADVANTAGE_THRESHOLD_MILLI,
            pacing_cooldown_ticks: DEFAULT_PACING_COOLDOWN_TICKS,
            max_tracked_peers: DEFAULT_MAX_TRACKED_PEERS,
        }
    }
}

impl PredictionWindowConfig {
    pub fn validate(&self) -> Result<(), PredictionWindowError> {
        if self.tick_duration_us == 0
            || self.tick_duration_us > MAX_ALLOWED_PREDICTION_TICK_DURATION_US
        {
            return Err(PredictionWindowError::InvalidConfig {
                field: "tick_duration_us",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_PREDICTION_TICK_DURATION_US}, got {}",
                    self.tick_duration_us
                ),
            });
        }
        if self.max_input_delay_frames > MAX_ALLOWED_INPUT_DELAY {
            return Err(PredictionWindowError::InvalidConfig {
                field: "max_input_delay_frames",
                reason: format!(
                    "must be <= {MAX_ALLOWED_INPUT_DELAY}, got {}",
                    self.max_input_delay_frames
                ),
            });
        }
        if self.min_input_delay_frames > self.max_input_delay_frames {
            return Err(PredictionWindowError::InvalidConfig {
                field: "min_input_delay_frames",
                reason: format!(
                    "min ({}) exceeds max ({})",
                    self.min_input_delay_frames, self.max_input_delay_frames
                ),
            });
        }
        if self.initial_input_delay_frames < self.min_input_delay_frames
            || self.initial_input_delay_frames > self.max_input_delay_frames
        {
            return Err(PredictionWindowError::InvalidConfig {
                field: "initial_input_delay_frames",
                reason: format!(
                    "must be within {}..={}, got {}",
                    self.min_input_delay_frames,
                    self.max_input_delay_frames,
                    self.initial_input_delay_frames
                ),
            });
        }
        if self.max_prediction_frames == 0
            || self.max_prediction_frames > MAX_ALLOWED_PREDICTION_FRAMES
        {
            return Err(PredictionWindowError::InvalidConfig {
                field: "max_prediction_frames",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_PREDICTION_FRAMES}, got {}",
                    self.max_prediction_frames
                ),
            });
        }
        if self.sample_window_size < MIN_PREDICTION_WINDOW_SIZE
            || self.sample_window_size > MAX_PREDICTION_WINDOW_SIZE
        {
            return Err(PredictionWindowError::InvalidConfig {
                field: "sample_window_size",
                reason: format!(
                    "must be in {MIN_PREDICTION_WINDOW_SIZE}..={MAX_PREDICTION_WINDOW_SIZE}, got {}",
                    self.sample_window_size
                ),
            });
        }
        if self.increase_hold_ticks == 0 {
            return Err(PredictionWindowError::InvalidConfig {
                field: "increase_hold_ticks",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.decrease_hold_ticks == 0 {
            return Err(PredictionWindowError::InvalidConfig {
                field: "decrease_hold_ticks",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.advantage_ewma_alpha_ppm == 0 || self.advantage_ewma_alpha_ppm > PPM_SCALE {
            return Err(PredictionWindowError::InvalidConfig {
                field: "advantage_ewma_alpha_ppm",
                reason: format!(
                    "must be in 1..={PPM_SCALE}, got {}",
                    self.advantage_ewma_alpha_ppm
                ),
            });
        }
        if self.hold_advantage_threshold_milli <= 0 {
            return Err(PredictionWindowError::InvalidConfig {
                field: "hold_advantage_threshold_milli",
                reason: format!("must be > 0, got {}", self.hold_advantage_threshold_milli),
            });
        }
        if self.fast_forward_advantage_threshold_milli <= 0 {
            return Err(PredictionWindowError::InvalidConfig {
                field: "fast_forward_advantage_threshold_milli",
                reason: format!(
                    "must be > 0, got {}",
                    self.fast_forward_advantage_threshold_milli
                ),
            });
        }
        if self.max_tracked_peers == 0 || self.max_tracked_peers > MAX_TRACKED_PEERS {
            return Err(PredictionWindowError::InvalidConfig {
                field: "max_tracked_peers",
                reason: format!(
                    "must be in 1..={MAX_TRACKED_PEERS}, got {}",
                    self.max_tracked_peers
                ),
            });
        }
        Ok(())
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick_duration_us);
        hasher.write_u32(u32::from(self.min_input_delay_frames));
        hasher.write_u32(u32::from(self.max_input_delay_frames));
        hasher.write_u32(u32::from(self.initial_input_delay_frames));
        hasher.write_u32(u32::from(self.max_prediction_frames));
        hasher.write_u64(self.sample_window_size as u64);
        hasher.write_u64(self.increase_hysteresis_us);
        hasher.write_u64(self.decrease_hysteresis_us);
        hasher.write_u32(self.increase_hold_ticks);
        hasher.write_u32(self.decrease_hold_ticks);
        hasher.write_u32(self.advantage_ewma_alpha_ppm);
        hasher.write_i64(self.hold_advantage_threshold_milli);
        hasher.write_i64(self.fast_forward_advantage_threshold_milli);
        hasher.write_u32(self.pacing_cooldown_ticks);
        hasher.write_u64(self.max_tracked_peers as u64);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerSyncSample {
    pub peer: PlayerHandle,
    pub rtt_us: u64,
    pub jitter_us: u64,
    pub remote_confirmed_tick: u64,
    pub local_frame_advantage: i32,
    pub remote_frame_advantage: i32,
}

impl PeerSyncSample {
    pub fn validate(&self) -> Result<(), PredictionWindowError> {
        if self.rtt_us > MAX_ALLOWED_RTT_US {
            return Err(PredictionWindowError::InvalidSample {
                field: "rtt_us",
                reason: format!(
                    "exceeds max allowed {MAX_ALLOWED_RTT_US}, got {}",
                    self.rtt_us
                ),
            });
        }
        if self.jitter_us > MAX_ALLOWED_JITTER_US {
            return Err(PredictionWindowError::InvalidSample {
                field: "jitter_us",
                reason: format!(
                    "exceeds max allowed {MAX_ALLOWED_JITTER_US}, got {}",
                    self.jitter_us
                ),
            });
        }
        let max_adv = i64::from(MAX_ALLOWED_FRAME_ADVANTAGE).unsigned_abs();
        if i64::from(self.local_frame_advantage).unsigned_abs() > max_adv {
            return Err(PredictionWindowError::InvalidSample {
                field: "local_frame_advantage",
                reason: format!(
                    "out of range -{MAX_ALLOWED_FRAME_ADVANTAGE}..={MAX_ALLOWED_FRAME_ADVANTAGE}, got {}",
                    self.local_frame_advantage
                ),
            });
        }
        if i64::from(self.remote_frame_advantage).unsigned_abs() > max_adv {
            return Err(PredictionWindowError::InvalidSample {
                field: "remote_frame_advantage",
                reason: format!(
                    "out of range -{MAX_ALLOWED_FRAME_ADVANTAGE}..={MAX_ALLOWED_FRAME_ADVANTAGE}, got {}",
                    self.remote_frame_advantage
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TickPacingDecision {
    pub local_tick: u64,
    pub pacing_action: PacingAction,
    pub recommended_input_delay: u8,
    pub previous_input_delay: u8,
    pub delay_changed: bool,
    pub prediction_depth: u64,
    pub remaining_prediction_headroom: u64,
    pub net_frame_advantage_milli: i64,
    pub effective_latency_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerWindowTelemetry {
    pub peer: PlayerHandle,
    pub sample_count: u64,
    pub confirmed_tick: u64,
    pub latest_rtt_us: u64,
    pub latest_jitter_us: u64,
    pub median_rtt_us: u64,
    pub peak_jitter_us: u64,
    pub effective_latency_us: u64,
    pub smoothed_advantage_milli: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredictionWindowTelemetry {
    pub last_evaluated_tick: Option<u64>,
    pub current_input_delay: u8,
    pub target_input_delay: u8,
    pub min_confirmed_tick: u64,
    pub prediction_depth: u64,
    pub max_prediction_frames: u8,
    pub max_observed_prediction_depth: u64,
    pub worst_effective_rtt_us: u64,
    pub worst_effective_jitter_us: u64,
    pub effective_latency_us: u64,
    pub smoothed_frame_advantage_milli: i64,
    pub last_pacing_action: PacingAction,
    pub delay_increase_count: u64,
    pub delay_decrease_count: u64,
    pub advance_count: u64,
    pub hold_one_tick_count: u64,
    pub fast_forward_count: u64,
    pub exhausted_count: u64,
    pub accepted_samples: u64,
    pub out_of_order_confirmations: u64,
    pub tracked_peer_count: usize,
    pub peers: BTreeMap<PlayerHandle, PeerWindowTelemetry>,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerWindowState {
    rtt_window: VecDeque<u64>,
    jitter_window: VecDeque<u64>,
    sample_count: u64,
    confirmed_tick: u64,
    latest_rtt_us: u64,
    latest_jitter_us: u64,
    smoothed_advantage_milli: i64,
}

impl PeerWindowState {
    fn new(capacity: usize, first: &PeerSyncSample) -> Self {
        let mut rtt_window = VecDeque::with_capacity(capacity);
        let mut jitter_window = VecDeque::with_capacity(capacity);
        rtt_window.push_back(first.rtt_us);
        jitter_window.push_back(first.jitter_us);
        let net_adv_milli =
            net_advantage_milli(first.local_frame_advantage, first.remote_frame_advantage);
        Self {
            rtt_window,
            jitter_window,
            sample_count: 1,
            confirmed_tick: first.remote_confirmed_tick,
            latest_rtt_us: first.rtt_us,
            latest_jitter_us: first.jitter_us,
            smoothed_advantage_milli: net_adv_milli,
        }
    }

    fn push_sample(&mut self, sample: &PeerSyncSample, window_size: usize, alpha_ppm: u32) -> bool {
        if self.rtt_window.len() >= window_size {
            self.rtt_window.pop_front();
        }
        self.rtt_window.push_back(sample.rtt_us);

        if self.jitter_window.len() >= window_size {
            self.jitter_window.pop_front();
        }
        self.jitter_window.push_back(sample.jitter_us);

        self.sample_count = self.sample_count.saturating_add(1);
        self.latest_rtt_us = sample.rtt_us;
        self.latest_jitter_us = sample.jitter_us;

        let out_of_order = sample.remote_confirmed_tick < self.confirmed_tick;
        if !out_of_order {
            self.confirmed_tick = sample.remote_confirmed_tick;
        }

        let net_adv_milli =
            net_advantage_milli(sample.local_frame_advantage, sample.remote_frame_advantage);
        self.smoothed_advantage_milli =
            ewma_i64(self.smoothed_advantage_milli, net_adv_milli, alpha_ppm);
        out_of_order
    }

    #[must_use]
    fn median_rtt_us(&self) -> u64 {
        window_median_u64(&self.rtt_window)
    }

    #[must_use]
    fn peak_jitter_us(&self) -> u64 {
        self.jitter_window.iter().copied().max().unwrap_or(0)
    }

    #[must_use]
    fn effective_latency_us(&self) -> u64 {
        (self.median_rtt_us() / 2).saturating_add(self.peak_jitter_us())
    }

    #[must_use]
    fn telemetry(&self, peer: PlayerHandle) -> PeerWindowTelemetry {
        let median_rtt_us = self.median_rtt_us();
        let peak_jitter_us = self.peak_jitter_us();
        let effective_latency_us = (median_rtt_us / 2).saturating_add(peak_jitter_us);
        PeerWindowTelemetry {
            peer,
            sample_count: self.sample_count,
            confirmed_tick: self.confirmed_tick,
            latest_rtt_us: self.latest_rtt_us,
            latest_jitter_us: self.latest_jitter_us,
            median_rtt_us,
            peak_jitter_us,
            effective_latency_us,
            smoothed_advantage_milli: self.smoothed_advantage_milli,
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.sample_count);
        hasher.write_u64(self.confirmed_tick);
        hasher.write_u64(self.latest_rtt_us);
        hasher.write_u64(self.latest_jitter_us);
        hasher.write_i64(self.smoothed_advantage_milli);
        hasher.write_u64(self.rtt_window.len() as u64);
        for &v in &self.rtt_window {
            hasher.write_u64(v);
        }
        hasher.write_u64(self.jitter_window.len() as u64);
        for &v in &self.jitter_window {
            hasher.write_u64(v);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PredictionWindowRuntimeState {
    last_evaluated_tick: Option<u64>,
    current_input_delay: u8,
    target_input_delay: u8,
    increase_streak: u32,
    decrease_streak: u32,
    pacing_cooldown_remaining: u32,
    last_pacing_action: PacingAction,
    max_observed_prediction_depth: u64,
    delay_increase_count: u64,
    delay_decrease_count: u64,
    advance_count: u64,
    hold_one_tick_count: u64,
    fast_forward_count: u64,
    exhausted_count: u64,
    accepted_samples: u64,
    out_of_order_confirmations: u64,
    peers: BTreeMap<PlayerHandle, PeerWindowState>,
}

impl PredictionWindowRuntimeState {
    fn initial(config: &PredictionWindowConfig) -> Self {
        Self {
            last_evaluated_tick: None,
            current_input_delay: config.initial_input_delay_frames,
            target_input_delay: config.initial_input_delay_frames,
            increase_streak: 0,
            decrease_streak: 0,
            pacing_cooldown_remaining: 0,
            last_pacing_action: PacingAction::Advance,
            max_observed_prediction_depth: 0,
            delay_increase_count: 0,
            delay_decrease_count: 0,
            advance_count: 0,
            hold_one_tick_count: 0,
            fast_forward_count: 0,
            exhausted_count: 0,
            accepted_samples: 0,
            out_of_order_confirmations: 0,
            peers: BTreeMap::new(),
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.last_evaluated_tick.is_some());
        hasher.write_u64(self.last_evaluated_tick.unwrap_or(0));
        hasher.write_u32(u32::from(self.current_input_delay));
        hasher.write_u32(u32::from(self.target_input_delay));
        hasher.write_u32(self.increase_streak);
        hasher.write_u32(self.decrease_streak);
        hasher.write_u32(self.pacing_cooldown_remaining);
        hasher.write_u32(self.last_pacing_action.discriminant());
        hasher.write_u64(self.max_observed_prediction_depth);
        hasher.write_u64(self.delay_increase_count);
        hasher.write_u64(self.delay_decrease_count);
        hasher.write_u64(self.advance_count);
        hasher.write_u64(self.hold_one_tick_count);
        hasher.write_u64(self.fast_forward_count);
        hasher.write_u64(self.exhausted_count);
        hasher.write_u64(self.accepted_samples);
        hasher.write_u64(self.out_of_order_confirmations);
        hasher.write_u64(self.peers.len() as u64);
        for (&handle, peer) in &self.peers {
            hasher.write_u32(u32::from(handle.0));
            peer.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PredictionWindowPieSnapshot {
    config: PredictionWindowConfig,
    runtime: PredictionWindowRuntimeState,
}

#[derive(Debug, Clone)]
pub struct PredictionWindowController {
    config: PredictionWindowConfig,
    runtime: PredictionWindowRuntimeState,
    pie_snapshot: Option<Box<PredictionWindowPieSnapshot>>,
}

impl PredictionWindowController {
    pub fn new(config: PredictionWindowConfig) -> Result<Self, PredictionWindowError> {
        config.validate()?;
        let runtime = PredictionWindowRuntimeState::initial(&config);
        Ok(Self {
            config,
            runtime,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> PredictionWindowConfig {
        self.config
    }

    #[must_use]
    pub const fn current_input_delay(&self) -> u8 {
        self.runtime.current_input_delay
    }

    #[must_use]
    pub const fn target_input_delay(&self) -> u8 {
        self.runtime.target_input_delay
    }

    #[must_use]
    pub fn tracked_peer_count(&self) -> usize {
        self.runtime.peers.len()
    }

    pub fn record_peer_sample(
        &mut self,
        sample: PeerSyncSample,
    ) -> Result<(), PredictionWindowError> {
        sample.validate()?;
        if let Some(existing) = self.runtime.peers.get_mut(&sample.peer) {
            let out_of_order = existing.push_sample(
                &sample,
                self.config.sample_window_size,
                self.config.advantage_ewma_alpha_ppm,
            );
            if out_of_order {
                self.runtime.out_of_order_confirmations =
                    self.runtime.out_of_order_confirmations.saturating_add(1);
            }
        } else {
            if self.runtime.peers.len() >= self.config.max_tracked_peers {
                return Err(PredictionWindowError::PeerCapacityExceeded {
                    peer: sample.peer,
                    max_tracked_peers: self.config.max_tracked_peers,
                });
            }
            let state = PeerWindowState::new(self.config.sample_window_size, &sample);
            self.runtime.peers.insert(sample.peer, state);
        }
        self.runtime.accepted_samples = self.runtime.accepted_samples.saturating_add(1);
        Ok(())
    }

    pub fn remove_peer(&mut self, peer: PlayerHandle) -> bool {
        self.runtime.peers.remove(&peer).is_some()
    }

    pub fn evaluate_tick(
        &mut self,
        local_tick: u64,
    ) -> Result<TickPacingDecision, PredictionWindowError> {
        if let Some(prev) = self.runtime.last_evaluated_tick
            && local_tick < prev
        {
            return Err(PredictionWindowError::NonMonotonicTick {
                previous_tick: prev,
                provided_tick: local_tick,
            });
        }
        self.runtime.last_evaluated_tick = Some(local_tick);

        let bottleneck = self.bottleneck_peer();
        let (min_confirmed_tick, prediction_depth) = match bottleneck {
            Some((_, confirmed_tick)) => {
                (confirmed_tick, local_tick.saturating_sub(confirmed_tick))
            }
            None => (local_tick, 0),
        };
        if prediction_depth > self.runtime.max_observed_prediction_depth {
            self.runtime.max_observed_prediction_depth = prediction_depth;
        }

        let max_depth = u64::from(self.config.max_prediction_frames);
        if let Some((bottleneck_peer, confirmed_tick)) = bottleneck
            && prediction_depth >= max_depth
        {
            self.runtime.exhausted_count = self.runtime.exhausted_count.saturating_add(1);
            return Err(PredictionWindowError::PredictionWindowExhausted {
                local_tick,
                confirmed_tick,
                prediction_depth,
                max_prediction_frames: self.config.max_prediction_frames,
                bottleneck_peer,
            });
        }

        let effective_latency_us = self.worst_effective_latency_us();
        let previous_input_delay = self.runtime.current_input_delay;
        self.update_input_delay_hysteresis(effective_latency_us);
        let recommended_input_delay = self.runtime.current_input_delay;
        let delay_changed = recommended_input_delay != previous_input_delay;

        let net_frame_advantage_milli = self.aggregate_frame_advantage_milli();
        let pacing_action = self.decide_pacing_action(net_frame_advantage_milli);
        self.runtime.last_pacing_action = pacing_action;

        let _ = min_confirmed_tick;
        Ok(TickPacingDecision {
            local_tick,
            pacing_action,
            recommended_input_delay,
            previous_input_delay,
            delay_changed,
            prediction_depth,
            remaining_prediction_headroom: max_depth.saturating_sub(prediction_depth),
            net_frame_advantage_milli,
            effective_latency_us,
        })
    }

    pub fn reset(&mut self) {
        self.runtime = PredictionWindowRuntimeState::initial(&self.config);
    }

    #[must_use]
    pub fn telemetry(&self) -> PredictionWindowTelemetry {
        let mut peers = BTreeMap::new();
        let mut worst_effective_rtt_us = 0_u64;
        let mut worst_effective_jitter_us = 0_u64;
        let mut effective_latency_us = 0_u64;
        for (&handle, state) in &self.runtime.peers {
            let t = state.telemetry(handle);
            worst_effective_rtt_us = worst_effective_rtt_us.max(t.median_rtt_us);
            worst_effective_jitter_us = worst_effective_jitter_us.max(t.peak_jitter_us);
            effective_latency_us = effective_latency_us.max(t.effective_latency_us);
            peers.insert(handle, t);
        }

        let last_tick = self.runtime.last_evaluated_tick.unwrap_or(0);
        let (min_confirmed_tick, prediction_depth) = match self.bottleneck_peer() {
            Some((_, confirmed)) => (confirmed, last_tick.saturating_sub(confirmed)),
            None => (last_tick, 0),
        };

        PredictionWindowTelemetry {
            last_evaluated_tick: self.runtime.last_evaluated_tick,
            current_input_delay: self.runtime.current_input_delay,
            target_input_delay: self.runtime.target_input_delay,
            min_confirmed_tick,
            prediction_depth,
            max_prediction_frames: self.config.max_prediction_frames,
            max_observed_prediction_depth: self.runtime.max_observed_prediction_depth,
            worst_effective_rtt_us,
            worst_effective_jitter_us,
            effective_latency_us,
            smoothed_frame_advantage_milli: self.aggregate_frame_advantage_milli(),
            last_pacing_action: self.runtime.last_pacing_action,
            delay_increase_count: self.runtime.delay_increase_count,
            delay_decrease_count: self.runtime.delay_decrease_count,
            advance_count: self.runtime.advance_count,
            hold_one_tick_count: self.runtime.hold_one_tick_count,
            fast_forward_count: self.runtime.fast_forward_count,
            exhausted_count: self.runtime.exhausted_count,
            accepted_samples: self.runtime.accepted_samples,
            out_of_order_confirmations: self.runtime.out_of_order_confirmations,
            tracked_peer_count: self.runtime.peers.len(),
            peers,
            state_hash: self.state_hash(),
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(PREDICTION_WINDOW_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    #[must_use]
    fn bottleneck_peer(&self) -> Option<(PlayerHandle, u64)> {
        let mut result: Option<(PlayerHandle, u64)> = None;
        for (&handle, peer) in &self.runtime.peers {
            match result {
                None => result = Some((handle, peer.confirmed_tick)),
                Some((_, best_confirmed)) if peer.confirmed_tick < best_confirmed => {
                    result = Some((handle, peer.confirmed_tick));
                }
                _ => {}
            }
        }
        result
    }

    #[must_use]
    fn worst_effective_latency_us(&self) -> u64 {
        self.runtime
            .peers
            .values()
            .map(PeerWindowState::effective_latency_us)
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    fn aggregate_frame_advantage_milli(&self) -> i64 {
        if self.runtime.peers.is_empty() {
            return 0;
        }
        let mut best = 0_i64;
        let mut best_abs = 0_u128;
        for peer in self.runtime.peers.values() {
            let abs = i128::from(peer.smoothed_advantage_milli).unsigned_abs();
            if abs > best_abs {
                best_abs = abs;
                best = peer.smoothed_advantage_milli;
            }
        }
        best
    }

    fn update_input_delay_hysteresis(&mut self, effective_latency_us: u64) {
        if self.runtime.peers.is_empty() {
            self.runtime.target_input_delay = self.runtime.current_input_delay;
            self.runtime.increase_streak = 0;
            self.runtime.decrease_streak = 0;
            return;
        }

        let tick_us = self.config.tick_duration_us;
        let raw_frames = effective_latency_us.saturating_add(tick_us.saturating_sub(1)) / tick_us;
        let clamped_target = raw_frames
            .min(u64::from(self.config.max_input_delay_frames))
            .max(u64::from(self.config.min_input_delay_frames)) as u8;
        self.runtime.target_input_delay = clamped_target;

        let current = self.runtime.current_input_delay;
        let current_budget_us = u64::from(current).saturating_mul(tick_us);
        let increase_trigger_us =
            current_budget_us.saturating_add(self.config.increase_hysteresis_us);

        let should_increase = current < self.config.max_input_delay_frames
            && effective_latency_us > increase_trigger_us;

        let lower_budget_us = u64::from(current.saturating_sub(1)).saturating_mul(tick_us);
        let should_decrease = current > self.config.min_input_delay_frames
            && effective_latency_us.saturating_add(self.config.decrease_hysteresis_us)
                <= lower_budget_us;

        if should_increase {
            self.runtime.decrease_streak = 0;
            self.runtime.increase_streak = self.runtime.increase_streak.saturating_add(1);
            if self.runtime.increase_streak >= self.config.increase_hold_ticks {
                self.runtime.current_input_delay = current.saturating_add(1);
                self.runtime.increase_streak = 0;
                self.runtime.delay_increase_count =
                    self.runtime.delay_increase_count.saturating_add(1);
            }
        } else if should_decrease {
            self.runtime.increase_streak = 0;
            self.runtime.decrease_streak = self.runtime.decrease_streak.saturating_add(1);
            if self.runtime.decrease_streak >= self.config.decrease_hold_ticks {
                self.runtime.current_input_delay = current.saturating_sub(1);
                self.runtime.decrease_streak = 0;
                self.runtime.delay_decrease_count =
                    self.runtime.delay_decrease_count.saturating_add(1);
            }
        } else {
            self.runtime.increase_streak = 0;
            self.runtime.decrease_streak = 0;
        }
    }

    fn decide_pacing_action(&mut self, net_advantage_milli: i64) -> PacingAction {
        if self.runtime.pacing_cooldown_remaining > 0 {
            self.runtime.pacing_cooldown_remaining -= 1;
            self.runtime.advance_count = self.runtime.advance_count.saturating_add(1);
            return PacingAction::Advance;
        }

        if net_advantage_milli >= self.config.hold_advantage_threshold_milli {
            self.runtime.pacing_cooldown_remaining = self.config.pacing_cooldown_ticks;
            self.runtime.hold_one_tick_count = self.runtime.hold_one_tick_count.saturating_add(1);
            PacingAction::HoldOneTick
        } else if net_advantage_milli <= -self.config.fast_forward_advantage_threshold_milli {
            self.runtime.pacing_cooldown_remaining = self.config.pacing_cooldown_ticks;
            self.runtime.fast_forward_count = self.runtime.fast_forward_count.saturating_add(1);
            PacingAction::FastForward
        } else {
            self.runtime.advance_count = self.runtime.advance_count.saturating_add(1);
            PacingAction::Advance
        }
    }
}

impl PieParticipant for PredictionWindowController {
    fn participant_name(&self) -> &'static str {
        "net_prediction_window"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(PredictionWindowPieSnapshot {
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

#[must_use]
fn net_advantage_milli(local_frame_advantage: i32, remote_frame_advantage: i32) -> i64 {
    let diff = i64::from(local_frame_advantage).saturating_sub(i64::from(remote_frame_advantage));
    diff.saturating_mul(FRAME_ADVANTAGE_MILLI_SCALE)
}

#[must_use]
fn ewma_i64(prev: i64, sample: i64, alpha_ppm: u32) -> i64 {
    let alpha = i128::from(alpha_ppm);
    let inv = i128::from(PPM_SCALE.saturating_sub(alpha_ppm));
    let blended = i128::from(sample)
        .saturating_mul(alpha)
        .saturating_add(i128::from(prev).saturating_mul(inv));
    (blended / i128::from(PPM_SCALE)) as i64
}

#[must_use]
fn window_median_u64(window: &VecDeque<u64>) -> u64 {
    if window.is_empty() {
        return 0;
    }
    let mut sorted: Vec<u64> = window.iter().copied().collect();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        let a = u128::from(sorted[mid - 1]);
        let b = u128::from(sorted[mid]);
        ((a + b) / 2) as u64
    }
}
