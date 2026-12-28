use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::types::{PPM_SCALE, PlayerHandle};

/// Domain separator for BLAKE3 state hashing of [`ClockSyncEstimator`].
pub const CLOCK_SYNC_HASH_DOMAIN: &[u8] = b"unbound-engine-net::clock_sync_estimator::v1";

/// Basis points scale (`10_000` bps = `100%`).
pub const CLOCK_SYNC_BPS_SCALE: u32 = 10_000;

/// Default bounded ring capacity per peer.
pub const DEFAULT_CLOCK_SYNC_WINDOW_SIZE: usize = 16;
/// Minimum allowed sample ring capacity per peer.
pub const MIN_CLOCK_SYNC_WINDOW_SIZE: usize = 3;
/// Maximum allowed sample ring capacity per peer.
pub const MAX_CLOCK_SYNC_WINDOW_SIZE: usize = 128;

/// Default minimum inlier samples required for full confidence lock.
pub const DEFAULT_MIN_SAMPLES_FOR_LOCK: usize = 4;

/// Default simulation tick duration in microseconds (~60 Hz).
pub const DEFAULT_CLOCK_SYNC_TICK_DURATION_US: u64 = 16_667;
/// Maximum allowed tick duration in microseconds (1 second).
pub const MAX_ALLOWED_CLOCK_TICK_DURATION_US: u64 = 1_000_000;

/// Default MAD outlier multiplier in basis points (`30_000` bps = `3.0x` MAD).
pub const DEFAULT_MAD_THRESHOLD_BPS: u32 = 30_000;
/// Minimum allowed MAD outlier multiplier in basis points (`10_000` bps = `1.0x` MAD).
pub const MIN_MAD_THRESHOLD_BPS: u32 = 10_000;
/// Maximum allowed MAD outlier multiplier in basis points (`100_000` bps = `10.0x` MAD).
pub const MAX_MAD_THRESHOLD_BPS: u32 = 100_000;

/// Default minimum MAD floor in microseconds to avoid rejecting tiny jitter when MAD is zero.
pub const DEFAULT_MAD_FLOOR_US: u64 = 500;
/// Maximum allowed MAD floor in microseconds.
pub const MAX_ALLOWED_MAD_FLOOR_US: u64 = 1_000_000;

/// Default hard-snap offset threshold in microseconds (50 ms).
pub const DEFAULT_HARD_SNAP_THRESHOLD_US: u64 = 50_000;
/// Maximum allowed hard-snap threshold in microseconds (60 s).
pub const MAX_ALLOWED_HARD_SNAP_THRESHOLD_US: u64 = 60_000_000;

/// Default maximum clock slew rate in PPM (`50_000` PPM = `5%`).
pub const DEFAULT_MAX_SLEW_PPM: u32 = 50_000;
/// Maximum allowed clock slew rate in PPM (`250_000` PPM = `25%`).
pub const MAX_ALLOWED_SLEW_PPM: u32 = 250_000;

/// Default maximum estimated clock drift magnitude in PPM (`20_000` PPM = `2%`).
pub const DEFAULT_MAX_DRIFT_PPM: i32 = 20_000;
/// Maximum allowed clock drift clamp in PPM (`200_000` PPM = `20%`).
pub const MAX_ALLOWED_CLOCK_DRIFT_PPM: i32 = 200_000;

/// Default offset deadband in microseconds below which slew holds at zero.
pub const DEFAULT_CLOCK_DEADBAND_US: u64 = 250;

/// Default maximum tracked peers.
pub const DEFAULT_CLOCK_SYNC_MAX_PEERS: usize = 8;
/// Hard ceiling for tracked peers.
pub const MAX_CLOCK_SYNC_PEERS: usize = 64;

/// Errors returned by [`ClockSyncEstimator`] configuration and sample ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClockSyncError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    BackwardTimestamp {
        field: &'static str,
        earlier_us: i64,
        later_us: i64,
    },
    TimestampOverflow {
        field: &'static str,
    },
    NegativeRtt {
        local_elapsed_us: i64,
        remote_processing_us: i64,
    },
    PeerCapacityExceeded {
        peer: PlayerHandle,
        max_tracked_peers: usize,
    },
}

impl fmt::Display for ClockSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid clock sync config field `{field}`: {reason}")
            }
            Self::BackwardTimestamp {
                field,
                earlier_us,
                later_us,
            } => write!(
                f,
                "backward timestamp on `{field}`: later={later_us}us < earlier={earlier_us}us"
            ),
            Self::TimestampOverflow { field } => {
                write!(f, "i64 timestamp arithmetic overflow on `{field}`")
            }
            Self::NegativeRtt {
                local_elapsed_us,
                remote_processing_us,
            } => write!(
                f,
                "negative round-trip time: local_elapsed={local_elapsed_us}us < remote_processing={remote_processing_us}us"
            ),
            Self::PeerCapacityExceeded {
                peer,
                max_tracked_peers,
            } => write!(
                f,
                "cannot track peer {peer}: max_tracked_peers={max_tracked_peers} reached"
            ),
        }
    }
}

impl Error for ClockSyncError {}

/// Recommended clock adjustment mode emitted by [`ClockSyncEstimator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClockSyncAction {
    /// Offset is within deadband or no samples are available; hold clock rate steady.
    #[default]
    Hold,
    /// Smoothly adjust clock rate within `max_slew_ppm`.
    Slew,
    /// Offset exceeds `hard_snap_threshold_us`; perform an explicit clock snap.
    Snap,
}

impl ClockSyncAction {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Hold => 0,
            Self::Slew => 1,
            Self::Snap => 2,
        }
    }
}

/// Configuration for [`ClockSyncEstimator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSyncConfig {
    pub sample_window_size: usize,
    pub min_samples_for_lock: usize,
    pub tick_duration_us: u64,
    pub mad_threshold_bps: u32,
    pub mad_floor_us: u64,
    pub hard_snap_threshold_us: u64,
    pub max_slew_ppm: u32,
    pub max_drift_ppm: i32,
    pub deadband_us: u64,
    pub max_tracked_peers: usize,
}

impl Default for ClockSyncConfig {
    fn default() -> Self {
        Self {
            sample_window_size: DEFAULT_CLOCK_SYNC_WINDOW_SIZE,
            min_samples_for_lock: DEFAULT_MIN_SAMPLES_FOR_LOCK,
            tick_duration_us: DEFAULT_CLOCK_SYNC_TICK_DURATION_US,
            mad_threshold_bps: DEFAULT_MAD_THRESHOLD_BPS,
            mad_floor_us: DEFAULT_MAD_FLOOR_US,
            hard_snap_threshold_us: DEFAULT_HARD_SNAP_THRESHOLD_US,
            max_slew_ppm: DEFAULT_MAX_SLEW_PPM,
            max_drift_ppm: DEFAULT_MAX_DRIFT_PPM,
            deadband_us: DEFAULT_CLOCK_DEADBAND_US,
            max_tracked_peers: DEFAULT_CLOCK_SYNC_MAX_PEERS,
        }
    }
}

impl ClockSyncConfig {
    /// Validates all configuration invariants.
    pub fn validate(&self) -> Result<(), ClockSyncError> {
        if self.sample_window_size < MIN_CLOCK_SYNC_WINDOW_SIZE
            || self.sample_window_size > MAX_CLOCK_SYNC_WINDOW_SIZE
        {
            return Err(ClockSyncError::InvalidConfig {
                field: "sample_window_size",
                reason: format!(
                    "must be in {MIN_CLOCK_SYNC_WINDOW_SIZE}..={MAX_CLOCK_SYNC_WINDOW_SIZE}, got {}",
                    self.sample_window_size
                ),
            });
        }
        if self.min_samples_for_lock == 0 || self.min_samples_for_lock > self.sample_window_size {
            return Err(ClockSyncError::InvalidConfig {
                field: "min_samples_for_lock",
                reason: format!(
                    "must be in 1..={}, got {}",
                    self.sample_window_size, self.min_samples_for_lock
                ),
            });
        }
        if self.tick_duration_us == 0 || self.tick_duration_us > MAX_ALLOWED_CLOCK_TICK_DURATION_US
        {
            return Err(ClockSyncError::InvalidConfig {
                field: "tick_duration_us",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_CLOCK_TICK_DURATION_US}, got {}",
                    self.tick_duration_us
                ),
            });
        }
        if self.mad_threshold_bps < MIN_MAD_THRESHOLD_BPS
            || self.mad_threshold_bps > MAX_MAD_THRESHOLD_BPS
        {
            return Err(ClockSyncError::InvalidConfig {
                field: "mad_threshold_bps",
                reason: format!(
                    "must be in {MIN_MAD_THRESHOLD_BPS}..={MAX_MAD_THRESHOLD_BPS}, got {}",
                    self.mad_threshold_bps
                ),
            });
        }
        if self.mad_floor_us == 0 || self.mad_floor_us > MAX_ALLOWED_MAD_FLOOR_US {
            return Err(ClockSyncError::InvalidConfig {
                field: "mad_floor_us",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_MAD_FLOOR_US}, got {}",
                    self.mad_floor_us
                ),
            });
        }
        if self.hard_snap_threshold_us == 0
            || self.hard_snap_threshold_us > MAX_ALLOWED_HARD_SNAP_THRESHOLD_US
        {
            return Err(ClockSyncError::InvalidConfig {
                field: "hard_snap_threshold_us",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_HARD_SNAP_THRESHOLD_US}, got {}",
                    self.hard_snap_threshold_us
                ),
            });
        }
        if self.max_slew_ppm == 0 || self.max_slew_ppm > MAX_ALLOWED_SLEW_PPM {
            return Err(ClockSyncError::InvalidConfig {
                field: "max_slew_ppm",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_SLEW_PPM}, got {}",
                    self.max_slew_ppm
                ),
            });
        }
        if self.max_drift_ppm <= 0 || self.max_drift_ppm > MAX_ALLOWED_CLOCK_DRIFT_PPM {
            return Err(ClockSyncError::InvalidConfig {
                field: "max_drift_ppm",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_CLOCK_DRIFT_PPM}, got {}",
                    self.max_drift_ppm
                ),
            });
        }
        if self.deadband_us > self.hard_snap_threshold_us {
            return Err(ClockSyncError::InvalidConfig {
                field: "deadband_us",
                reason: format!(
                    "must be <= hard_snap_threshold_us ({}), got {}",
                    self.hard_snap_threshold_us, self.deadband_us
                ),
            });
        }
        if self.max_tracked_peers == 0 || self.max_tracked_peers > MAX_CLOCK_SYNC_PEERS {
            return Err(ClockSyncError::InvalidConfig {
                field: "max_tracked_peers",
                reason: format!(
                    "must be in 1..={MAX_CLOCK_SYNC_PEERS}, got {}",
                    self.max_tracked_peers
                ),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn max_slew_us_per_tick(&self) -> i64 {
        let raw = (u128::from(self.tick_duration_us) * u128::from(self.max_slew_ppm))
            / u128::from(PPM_SCALE);
        let bounded = raw.max(1).min(i64::MAX as u128);
        bounded as i64
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.sample_window_size as u64);
        hasher.write_u64(self.min_samples_for_lock as u64);
        hasher.write_u64(self.tick_duration_us);
        hasher.write_u32(self.mad_threshold_bps);
        hasher.write_u64(self.mad_floor_us);
        hasher.write_u64(self.hard_snap_threshold_us);
        hasher.write_u32(self.max_slew_ppm);
        hasher.write_i32(self.max_drift_ppm);
        hasher.write_u64(self.deadband_us);
        hasher.write_u64(self.max_tracked_peers as u64);
    }
}

/// Explicit 4-timestamp Ping/Pong clock synchronization sample (integer microseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample {
    /// Local timestamp when the ping packet was sent (us).
    pub t1_send_us: i64,
    /// Remote timestamp when the ping packet was received (us).
    pub t2_recv_us: i64,
    /// Remote timestamp when the pong packet was sent (us).
    pub t3_send_us: i64,
    /// Local timestamp when the pong packet was received (us).
    pub t4_recv_us: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DerivedSample {
    local_midpoint_us: i64,
    offset_us: i64,
    rtt_us: u64,
}

impl ClockSample {
    /// Validates timestamp monotonicity and `i64` arithmetic bounds, returning
    /// `(offset_us, rtt_us)` on success.
    pub fn validate_and_derive(&self) -> Result<(i64, u64), ClockSyncError> {
        let derived = self.derive_internal()?;
        Ok((derived.offset_us, derived.rtt_us))
    }

    fn derive_internal(&self) -> Result<DerivedSample, ClockSyncError> {
        if self.t4_recv_us < self.t1_send_us {
            return Err(ClockSyncError::BackwardTimestamp {
                field: "t4_recv_us",
                earlier_us: self.t1_send_us,
                later_us: self.t4_recv_us,
            });
        }
        if self.t3_send_us < self.t2_recv_us {
            return Err(ClockSyncError::BackwardTimestamp {
                field: "t3_send_us",
                earlier_us: self.t2_recv_us,
                later_us: self.t3_send_us,
            });
        }

        let local_elapsed = i128::from(self.t4_recv_us) - i128::from(self.t1_send_us);
        if local_elapsed > i128::from(i64::MAX) {
            return Err(ClockSyncError::TimestampOverflow {
                field: "t4_recv_us - t1_send_us",
            });
        }

        let remote_processing = i128::from(self.t3_send_us) - i128::from(self.t2_recv_us);
        if remote_processing > i128::from(i64::MAX) {
            return Err(ClockSyncError::TimestampOverflow {
                field: "t3_send_us - t2_recv_us",
            });
        }

        let rtt_i128 = local_elapsed - remote_processing;
        if rtt_i128 < 0 {
            return Err(ClockSyncError::NegativeRtt {
                local_elapsed_us: local_elapsed as i64,
                remote_processing_us: remote_processing as i64,
            });
        }

        let leg_out = i128::from(self.t2_recv_us) - i128::from(self.t1_send_us);
        let leg_back = i128::from(self.t3_send_us) - i128::from(self.t4_recv_us);
        let offset_sum = leg_out
            .checked_add(leg_back)
            .ok_or(ClockSyncError::TimestampOverflow { field: "offset_us" })?;
        let offset_i128 = offset_sum / 2;
        if offset_i128 < i128::from(i64::MIN) || offset_i128 > i128::from(i64::MAX) {
            return Err(ClockSyncError::TimestampOverflow { field: "offset_us" });
        }

        let midpoint_i128 = i128::from(self.t1_send_us) + (local_elapsed / 2);
        if midpoint_i128 < i128::from(i64::MIN) || midpoint_i128 > i128::from(i64::MAX) {
            return Err(ClockSyncError::TimestampOverflow {
                field: "local_midpoint_us",
            });
        }

        Ok(DerivedSample {
            local_midpoint_us: midpoint_i128 as i64,
            offset_us: offset_i128 as i64,
            rtt_us: rtt_i128 as u64,
        })
    }
}

/// Controlled clock synchronization advice produced by [`ClockSyncEstimator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockSlewAdvice {
    /// Filtered clock offset (`remote - local`) in microseconds.
    pub offset_us: i64,
    /// Estimated clock drift rate in PPM (`remote` relative to `local`).
    pub drift_ppm: i32,
    /// Recommended clock adjustment per simulation tick in microseconds.
    pub slew_us_per_tick: i64,
    /// Estimation confidence in basis points (`0..=10_000`).
    pub confidence_bps: u16,
    /// Recommended adjustment mode (`Hold`, `Slew`, or `Snap`).
    pub action: ClockSyncAction,
    /// Median round-trip time across active inliers in microseconds.
    pub rtt_median_us: u64,
    /// Median absolute deviation (MAD) of raw window offsets in microseconds.
    pub mad_us: u64,
    /// Number of inlier samples used for the estimate.
    pub inlier_count: usize,
    /// Number of outlier samples excluded by the MAD filter in the current window.
    pub outlier_count: usize,
}

impl ClockSlewAdvice {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_i64(self.offset_us);
        hasher.write_i32(self.drift_ppm);
        hasher.write_i64(self.slew_us_per_tick);
        hasher.write_u32(u32::from(self.confidence_bps));
        hasher.write_u32(self.action.discriminant());
        hasher.write_u64(self.rtt_median_us);
        hasher.write_u64(self.mad_us);
        hasher.write_u64(self.inlier_count as u64);
        hasher.write_u64(self.outlier_count as u64);
    }
}

/// Per-peer telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerClockTelemetry {
    pub peer: PlayerHandle,
    pub window_len: usize,
    pub total_samples: u64,
    pub total_outliers_filtered: u64,
    pub snap_count: u64,
    pub slew_count: u64,
    pub hold_count: u64,
    pub latest_advice: ClockSlewAdvice,
}

/// Full estimator telemetry snapshot with domain-separated BLAKE3 state hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockSyncTelemetry {
    pub tracked_peer_count: usize,
    pub total_samples_accepted: u64,
    pub total_outliers_filtered: u64,
    pub total_snap_advices: u64,
    pub total_slew_advices: u64,
    pub total_hold_advices: u64,
    pub aggregate_advice: ClockSlewAdvice,
    pub peers: BTreeMap<PlayerHandle, PeerClockTelemetry>,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerClockState {
    window: VecDeque<DerivedSample>,
    total_samples: u64,
    total_outliers_filtered: u64,
    snap_count: u64,
    slew_count: u64,
    hold_count: u64,
    latest_advice: ClockSlewAdvice,
}

impl PeerClockState {
    fn new(capacity: usize) -> Self {
        Self {
            window: VecDeque::with_capacity(capacity),
            total_samples: 0,
            total_outliers_filtered: 0,
            snap_count: 0,
            slew_count: 0,
            hold_count: 0,
            latest_advice: ClockSlewAdvice::default(),
        }
    }

    fn push_and_evaluate(
        &mut self,
        sample: DerivedSample,
        config: &ClockSyncConfig,
    ) -> ClockSlewAdvice {
        if self.window.len() >= config.sample_window_size {
            self.window.pop_front();
        }
        self.window.push_back(sample);
        self.total_samples = self.total_samples.saturating_add(1);

        let (advice, latest_was_outlier) = compute_window_advice(&self.window, sample, config);
        if latest_was_outlier {
            self.total_outliers_filtered = self.total_outliers_filtered.saturating_add(1);
        }
        match advice.action {
            ClockSyncAction::Hold => self.hold_count = self.hold_count.saturating_add(1),
            ClockSyncAction::Slew => self.slew_count = self.slew_count.saturating_add(1),
            ClockSyncAction::Snap => self.snap_count = self.snap_count.saturating_add(1),
        }
        self.latest_advice = advice;
        advice
    }

    #[must_use]
    fn telemetry(&self, peer: PlayerHandle) -> PeerClockTelemetry {
        PeerClockTelemetry {
            peer,
            window_len: self.window.len(),
            total_samples: self.total_samples,
            total_outliers_filtered: self.total_outliers_filtered,
            snap_count: self.snap_count,
            slew_count: self.slew_count,
            hold_count: self.hold_count,
            latest_advice: self.latest_advice,
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.total_samples);
        hasher.write_u64(self.total_outliers_filtered);
        hasher.write_u64(self.snap_count);
        hasher.write_u64(self.slew_count);
        hasher.write_u64(self.hold_count);
        self.latest_advice.write_blake3(hasher);
        hasher.write_u64(self.window.len() as u64);
        for sample in &self.window {
            hasher.write_i64(sample.local_midpoint_us);
            hasher.write_i64(sample.offset_us);
            hasher.write_u64(sample.rtt_us);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClockSyncRuntimeState {
    peers: BTreeMap<PlayerHandle, PeerClockState>,
    total_samples_accepted: u64,
    total_outliers_filtered: u64,
    total_snap_advices: u64,
    total_slew_advices: u64,
    total_hold_advices: u64,
}

impl ClockSyncRuntimeState {
    fn initial() -> Self {
        Self {
            peers: BTreeMap::new(),
            total_samples_accepted: 0,
            total_outliers_filtered: 0,
            total_snap_advices: 0,
            total_slew_advices: 0,
            total_hold_advices: 0,
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.total_samples_accepted);
        hasher.write_u64(self.total_outliers_filtered);
        hasher.write_u64(self.total_snap_advices);
        hasher.write_u64(self.total_slew_advices);
        hasher.write_u64(self.total_hold_advices);
        hasher.write_u64(self.peers.len() as u64);
        for (&handle, state) in &self.peers {
            hasher.write_u32(u32::from(handle.0));
            state.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClockSyncPieSnapshot {
    config: ClockSyncConfig,
    runtime: ClockSyncRuntimeState,
}

/// Deterministic, headless, integer-only peer clock offset & drift estimator
/// with MAD jitter outlier rejection and bounded slew/snap control.
#[derive(Debug, Clone)]
pub struct ClockSyncEstimator {
    config: ClockSyncConfig,
    runtime: ClockSyncRuntimeState,
    pie_snapshot: Option<Box<ClockSyncPieSnapshot>>,
}

impl ClockSyncEstimator {
    /// Creates a new [`ClockSyncEstimator`] after validating `config`.
    pub fn new(config: ClockSyncConfig) -> Result<Self, ClockSyncError> {
        config.validate()?;
        Ok(Self {
            config,
            runtime: ClockSyncRuntimeState::initial(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable configuration of this estimator.
    #[must_use]
    pub const fn config(&self) -> ClockSyncConfig {
        self.config
    }

    /// Explicitly registers a peer (idempotent if already tracked).
    pub fn register_peer(&mut self, peer: PlayerHandle) -> Result<(), ClockSyncError> {
        if self.runtime.peers.contains_key(&peer) {
            return Ok(());
        }
        if self.runtime.peers.len() >= self.config.max_tracked_peers {
            return Err(ClockSyncError::PeerCapacityExceeded {
                peer,
                max_tracked_peers: self.config.max_tracked_peers,
            });
        }
        self.runtime
            .peers
            .insert(peer, PeerClockState::new(self.config.sample_window_size));
        Ok(())
    }

    /// Unregisters a peer and discards its sample ring.
    pub fn unregister_peer(&mut self, peer: PlayerHandle) -> bool {
        self.runtime.peers.remove(&peer).is_some()
    }

    /// Returns the deterministic set of currently tracked peers.
    #[must_use]
    pub fn tracked_peers(&self) -> BTreeSet<PlayerHandle> {
        self.runtime.peers.keys().copied().collect()
    }

    /// Returns the number of currently tracked peers.
    #[must_use]
    pub fn tracked_peer_count(&self) -> usize {
        self.runtime.peers.len()
    }

    /// Ingests an explicit 4-timestamp [`ClockSample`] for `peer`, updates the
    /// bounded sample ring, runs integer median + MAD outlier filtering, and
    /// returns the resulting [`ClockSlewAdvice`].
    pub fn record_sample(
        &mut self,
        peer: PlayerHandle,
        sample: ClockSample,
    ) -> Result<ClockSlewAdvice, ClockSyncError> {
        let derived = sample.derive_internal()?;
        if !self.runtime.peers.contains_key(&peer) {
            if self.runtime.peers.len() >= self.config.max_tracked_peers {
                return Err(ClockSyncError::PeerCapacityExceeded {
                    peer,
                    max_tracked_peers: self.config.max_tracked_peers,
                });
            }
            self.runtime
                .peers
                .insert(peer, PeerClockState::new(self.config.sample_window_size));
        }

        let peer_state = self
            .runtime
            .peers
            .get_mut(&peer)
            .expect("peer was just verified or inserted");
        let prev_outliers = peer_state.total_outliers_filtered;
        let advice = peer_state.push_and_evaluate(derived, &self.config);
        let new_outliers = peer_state
            .total_outliers_filtered
            .saturating_sub(prev_outliers);

        self.runtime.total_samples_accepted = self.runtime.total_samples_accepted.saturating_add(1);
        self.runtime.total_outliers_filtered = self
            .runtime
            .total_outliers_filtered
            .saturating_add(new_outliers);
        match advice.action {
            ClockSyncAction::Hold => {
                self.runtime.total_hold_advices = self.runtime.total_hold_advices.saturating_add(1);
            }
            ClockSyncAction::Slew => {
                self.runtime.total_slew_advices = self.runtime.total_slew_advices.saturating_add(1);
            }
            ClockSyncAction::Snap => {
                self.runtime.total_snap_advices = self.runtime.total_snap_advices.saturating_add(1);
            }
        }
        Ok(advice)
    }

    /// Returns the latest [`ClockSlewAdvice`] for a tracked peer, or `None` if unknown.
    #[must_use]
    pub fn advice_for_peer(&self, peer: PlayerHandle) -> Option<ClockSlewAdvice> {
        self.runtime.peers.get(&peer).map(|p| p.latest_advice)
    }

    /// Computes a deterministic aggregate [`ClockSlewAdvice`] across all tracked
    /// peers that have at least one sample. Returns a zero-confidence `Hold`
    /// advice when no peer has samples.
    #[must_use]
    pub fn aggregate_advice(&self) -> ClockSlewAdvice {
        let active: Vec<ClockSlewAdvice> = self
            .runtime
            .peers
            .values()
            .filter(|p| p.total_samples > 0)
            .map(|p| p.latest_advice)
            .collect();

        if active.is_empty() {
            return ClockSlewAdvice::default();
        }

        let mut offsets: Vec<i64> = active.iter().map(|a| a.offset_us).collect();
        let mut drifts: Vec<i64> = active.iter().map(|a| i64::from(a.drift_ppm)).collect();
        let mut rtts: Vec<u64> = active.iter().map(|a| a.rtt_median_us).collect();
        let mut mads: Vec<u64> = active.iter().map(|a| a.mad_us).collect();

        let offset_us = median_i64_slice(&mut offsets);
        let drift_ppm = median_i64_slice(&mut drifts).clamp(
            -i64::from(self.config.max_drift_ppm),
            i64::from(self.config.max_drift_ppm),
        ) as i32;
        let rtt_median_us = median_u64_slice(&mut rtts);
        let mad_us = median_u64_slice(&mut mads);

        let min_confidence = active.iter().map(|a| a.confidence_bps).min().unwrap_or(0);
        let total_inliers: usize = active.iter().map(|a| a.inlier_count).sum();
        let total_outliers: usize = active.iter().map(|a| a.outlier_count).sum();

        let (action, slew_us_per_tick) = decide_slew_action(offset_us, drift_ppm, &self.config);

        ClockSlewAdvice {
            offset_us,
            drift_ppm,
            slew_us_per_tick,
            confidence_bps: min_confidence,
            action,
            rtt_median_us,
            mad_us,
            inlier_count: total_inliers,
            outlier_count: total_outliers,
        }
    }

    /// Returns telemetry for a single tracked peer, if present.
    #[must_use]
    pub fn peer_telemetry(&self, peer: PlayerHandle) -> Option<PeerClockTelemetry> {
        self.runtime.peers.get(&peer).map(|p| p.telemetry(peer))
    }

    /// Returns a complete telemetry snapshot including [`Self::state_hash`].
    #[must_use]
    pub fn telemetry(&self) -> ClockSyncTelemetry {
        let mut peers = BTreeMap::new();
        for (&handle, state) in &self.runtime.peers {
            peers.insert(handle, state.telemetry(handle));
        }
        ClockSyncTelemetry {
            tracked_peer_count: self.runtime.peers.len(),
            total_samples_accepted: self.runtime.total_samples_accepted,
            total_outliers_filtered: self.runtime.total_outliers_filtered,
            total_snap_advices: self.runtime.total_snap_advices,
            total_slew_advices: self.runtime.total_slew_advices,
            total_hold_advices: self.runtime.total_hold_advices,
            aggregate_advice: self.aggregate_advice(),
            peers,
            state_hash: self.state_hash(),
        }
    }

    /// Resets all peer rings, offset estimates, drift estimates, and counters.
    pub fn reset(&mut self) {
        self.runtime = ClockSyncRuntimeState::initial();
    }

    /// Computes a domain-separated BLAKE3 digest of the full estimator state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(CLOCK_SYNC_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

impl PieParticipant for ClockSyncEstimator {
    fn participant_name(&self) -> &'static str {
        "net_clock_sync_estimator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(ClockSyncPieSnapshot {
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
fn compute_window_advice(
    window: &VecDeque<DerivedSample>,
    latest: DerivedSample,
    config: &ClockSyncConfig,
) -> (ClockSlewAdvice, bool) {
    if window.is_empty() {
        return (ClockSlewAdvice::default(), false);
    }

    let mut raw_offsets: Vec<i64> = window.iter().map(|s| s.offset_us).collect();
    let raw_median = median_i64_slice(&mut raw_offsets);

    let mut abs_devs: Vec<u64> = window
        .iter()
        .map(|s| abs_diff_i64(s.offset_us, raw_median))
        .collect();
    let mad_us = median_u64_slice(&mut abs_devs);

    let effective_mad = u128::from(mad_us.max(config.mad_floor_us));
    let max_allowed_scaled = effective_mad.saturating_mul(u128::from(config.mad_threshold_bps));

    let is_inlier = |offset_us: i64| -> bool {
        let dev = u128::from(abs_diff_i64(offset_us, raw_median));
        dev.saturating_mul(u128::from(CLOCK_SYNC_BPS_SCALE)) <= max_allowed_scaled
    };

    let mut inliers: Vec<DerivedSample> = Vec::with_capacity(window.len());
    for &s in window {
        if is_inlier(s.offset_us) {
            inliers.push(s);
        }
    }

    let latest_was_outlier = !is_inlier(latest.offset_us);

    if inliers.is_empty() {
        // Fallback safety: should not occur because raw_median itself is near central samples,
        // but guard defensively so we never panic on degenerate windows.
        inliers.extend(window.iter().copied());
    }

    let inlier_count = inliers.len();
    let outlier_count = window.len().saturating_sub(inlier_count);

    let mut inlier_offsets: Vec<i64> = inliers.iter().map(|s| s.offset_us).collect();
    let filtered_offset_us = median_i64_slice(&mut inlier_offsets);

    let mut inlier_rtts: Vec<u64> = inliers.iter().map(|s| s.rtt_us).collect();
    let rtt_median_us = median_u64_slice(&mut inlier_rtts);

    let drift_ppm = estimate_drift_ppm(&inliers, config.max_drift_ppm);
    let (action, slew_us_per_tick) = decide_slew_action(filtered_offset_us, drift_ppm, config);
    let confidence_bps = compute_confidence_bps(inlier_count, window.len(), mad_us, config);

    (
        ClockSlewAdvice {
            offset_us: filtered_offset_us,
            drift_ppm,
            slew_us_per_tick,
            confidence_bps,
            action,
            rtt_median_us,
            mad_us,
            inlier_count,
            outlier_count,
        },
        latest_was_outlier,
    )
}

#[must_use]
fn estimate_drift_ppm(inliers: &[DerivedSample], max_drift_ppm: i32) -> i32 {
    if inliers.len() < 2 {
        return 0;
    }

    let mid = inliers.len() / 2;
    let first_half = &inliers[..mid];
    let second_half = &inliers[mid..];

    let mut t1_vals: Vec<i64> = first_half.iter().map(|s| s.local_midpoint_us).collect();
    let mut t2_vals: Vec<i64> = second_half.iter().map(|s| s.local_midpoint_us).collect();
    let med_t1 = median_i64_slice(&mut t1_vals);
    let med_t2 = median_i64_slice(&mut t2_vals);

    let dt = i128::from(med_t2) - i128::from(med_t1);
    if dt <= 0 {
        return 0;
    }

    let mut y1_vals: Vec<i64> = first_half.iter().map(|s| s.offset_us).collect();
    let mut y2_vals: Vec<i64> = second_half.iter().map(|s| s.offset_us).collect();
    let med_y1 = median_i64_slice(&mut y1_vals);
    let med_y2 = median_i64_slice(&mut y2_vals);

    let dy = i128::from(med_y2) - i128::from(med_y1);
    let ppm_i128 = dy.saturating_mul(i128::from(PPM_SCALE)) / dt;
    let limit = i128::from(max_drift_ppm);
    ppm_i128.clamp(-limit, limit) as i32
}

#[must_use]
fn decide_slew_action(
    offset_us: i64,
    drift_ppm: i32,
    config: &ClockSyncConfig,
) -> (ClockSyncAction, i64) {
    let abs_offset = i128::from(offset_us).unsigned_abs();
    if abs_offset > u128::from(config.hard_snap_threshold_us) {
        return (ClockSyncAction::Snap, offset_us);
    }

    let max_slew = config.max_slew_us_per_tick();
    let drift_per_tick_us = (i128::from(config.tick_duration_us) * i128::from(drift_ppm)
        / i128::from(PPM_SCALE)) as i64;

    if abs_offset <= u128::from(config.deadband_us) {
        if drift_per_tick_us == 0 {
            return (ClockSyncAction::Hold, 0);
        }
        let clamped = drift_per_tick_us.clamp(-max_slew, max_slew);
        return (ClockSyncAction::Slew, clamped);
    }

    let desired = offset_us.saturating_add(drift_per_tick_us);
    let clamped = desired.clamp(-max_slew, max_slew);
    if clamped == 0 {
        (ClockSyncAction::Hold, 0)
    } else {
        (ClockSyncAction::Slew, clamped)
    }
}

#[must_use]
fn compute_confidence_bps(
    inlier_count: usize,
    window_len: usize,
    mad_us: u64,
    config: &ClockSyncConfig,
) -> u16 {
    if inlier_count == 0 || window_len == 0 {
        return 0;
    }

    let lock_target = config.min_samples_for_lock.max(1) as u128;
    let coverage_bps = ((inlier_count as u128).min(lock_target) * 5_000) / lock_target;
    let inlier_ratio_bps = ((inlier_count as u128) * 3_000) / (window_len as u128);

    let snap_thresh = u128::from(config.hard_snap_threshold_us.max(1));
    let clamped_mad = u128::from(mad_us).min(snap_thresh);
    let stability_bps = ((snap_thresh - clamped_mad) * 2_000) / snap_thresh;

    let total = coverage_bps
        .saturating_add(inlier_ratio_bps)
        .saturating_add(stability_bps)
        .min(u128::from(CLOCK_SYNC_BPS_SCALE));
    total as u16
}

#[must_use]
fn abs_diff_i64(a: i64, b: i64) -> u64 {
    let diff = i128::from(a) - i128::from(b);
    diff.unsigned_abs().min(u128::from(u64::MAX)) as u64
}

#[must_use]
fn median_i64_slice(values: &mut [i64]) -> i64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        let a = i128::from(values[mid - 1]);
        let b = i128::from(values[mid]);
        ((a + b) / 2) as i64
    }
}

#[must_use]
fn median_u64_slice(values: &mut [u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        let a = u128::from(values[mid - 1]);
        let b = u128::from(values[mid]);
        ((a + b) / 2) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sample(t1: i64, rtt: i64, proc_us: i64, true_offset: i64) -> ClockSample {
        let one_way = rtt / 2;
        let t2 = t1 + one_way + true_offset;
        let t3 = t2 + proc_us;
        let t4 = t1 + rtt + proc_us;
        ClockSample {
            t1_send_us: t1,
            t2_recv_us: t2,
            t3_send_us: t3,
            t4_recv_us: t4,
        }
    }

    #[test]
    fn exact_ntp_offset_and_rtt_derivation() {
        let s = mk_sample(100_000, 40_000, 200, 1_500);
        let (offset, rtt) = s.validate_and_derive().expect("valid sample");
        assert_eq!(offset, 1_500);
        assert_eq!(rtt, 40_000);
    }

    #[test]
    fn rejects_backward_and_overflow_timestamps() {
        let bad_local = ClockSample {
            t1_send_us: 200,
            t2_recv_us: 210,
            t3_send_us: 220,
            t4_recv_us: 100,
        };
        assert!(matches!(
            bad_local.validate_and_derive(),
            Err(ClockSyncError::BackwardTimestamp {
                field: "t4_recv_us",
                ..
            })
        ));

        let bad_remote = ClockSample {
            t1_send_us: 100,
            t2_recv_us: 300,
            t3_send_us: 250,
            t4_recv_us: 400,
        };
        assert!(matches!(
            bad_remote.validate_and_derive(),
            Err(ClockSyncError::BackwardTimestamp {
                field: "t3_send_us",
                ..
            })
        ));

        let overflow = ClockSample {
            t1_send_us: i64::MIN,
            t2_recv_us: 0,
            t3_send_us: 0,
            t4_recv_us: i64::MAX,
        };
        assert!(matches!(
            overflow.validate_and_derive(),
            Err(ClockSyncError::TimestampOverflow { .. })
        ));
    }

    #[test]
    fn empty_estimator_degrades_safely() {
        let est = ClockSyncEstimator::new(ClockSyncConfig::default()).expect("valid default");
        assert_eq!(est.tracked_peer_count(), 0);
        assert_eq!(est.advice_for_peer(PlayerHandle::new(0)), None);
        let agg = est.aggregate_advice();
        assert_eq!(agg.action, ClockSyncAction::Hold);
        assert_eq!(agg.confidence_bps, 0);
        assert_eq!(agg.offset_us, 0);
        assert_eq!(agg.slew_us_per_tick, 0);
    }
}
