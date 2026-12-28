use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for BLAKE3 state hashing of [`CongestionCwndController`].
pub const CONGESTION_CWND_CONTROLLER_HASH_DOMAIN: &[u8] =
    b"unbound.net.congestion_cwnd_controller.v1";

/// Fixed-point permille scale (`1_000` permille = `1.0`).
pub const CWND_PERMILLE_SCALE: u32 = 1_000;

/// Default maximum segment size (MSS) in bytes.
pub const DEFAULT_CWND_MSS_BYTES: u64 = 1_200;

/// Default initial congestion window in bytes (`10 * MSS`).
pub const DEFAULT_INITIAL_CWND_BYTES: u64 = 12_000;

/// Default minimum congestion window in bytes (`2 * MSS`).
pub const DEFAULT_MIN_CWND_BYTES: u64 = 2_400;

/// Default maximum congestion window in bytes (`1_000 * MSS`).
pub const DEFAULT_MAX_CWND_BYTES: u64 = 1_200_000;

/// Default initial slow-start threshold (`ssthresh`) in bytes.
pub const DEFAULT_INITIAL_SSTHRESH_BYTES: u64 = 64_000;

/// Default multiplicative decrease factor in permille (`500` = `0.5x`).
pub const DEFAULT_CWND_BACKOFF_PERMILLE: u32 = 500;

/// Default RTT inflation threshold in permille (`1_500` = `1.5x` minimum RTT).
pub const DEFAULT_RTT_INFLATION_THRESHOLD_PERMILLE: u32 = 1_500;

/// Deterministic identifier for a network peer managed by [`CongestionCwndController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NetPeerId(pub u64);

impl NetPeerId {
    /// Creates a new [`NetPeerId`] from a raw `u64` value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for NetPeerId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for NetPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer#{}", self.0)
    }
}

/// Congestion control phase for a single network peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionPhase {
    /// Exponential window growth until `cwnd_bytes >= ssthresh_bytes` or congestion occurs.
    SlowStart,
    /// Additive-increase linear window growth (`MSS * acked / cwnd`).
    CongestionAvoidance,
    /// Post-loss multiplicative backoff recovery cooldown phase.
    FastRecovery,
}

impl CongestionPhase {
    #[must_use]
    const fn as_u8(self) -> u8 {
        match self {
            Self::SlowStart => 0,
            Self::CongestionAvoidance => 1,
            Self::FastRecovery => 2,
        }
    }
}

/// Pure-integer configuration for [`CongestionCwndController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CwndConfig {
    /// Maximum segment size in bytes (must be `> 0`).
    pub mss_bytes: u64,
    /// Initial congestion window in bytes (`min_cwnd_bytes <= initial_cwnd_bytes <= max_cwnd_bytes`).
    pub initial_cwnd_bytes: u64,
    /// Minimum congestion window floor in bytes (must be `> 0`).
    pub min_cwnd_bytes: u64,
    /// Maximum congestion window ceiling in bytes.
    pub max_cwnd_bytes: u64,
    /// Initial slow-start threshold in bytes (must be `>= min_cwnd_bytes`).
    pub initial_ssthresh_bytes: u64,
    /// Multiplicative decrease factor in permille (strictly in `(0, 1000)`).
    pub backoff_permille: u32,
    /// Smoothed RTT to minimum RTT ratio threshold in permille (`> 1000`) for bufferbloat backoff.
    pub rtt_inflation_threshold_permille: u32,
}

impl Default for CwndConfig {
    fn default() -> Self {
        Self {
            mss_bytes: DEFAULT_CWND_MSS_BYTES,
            initial_cwnd_bytes: DEFAULT_INITIAL_CWND_BYTES,
            min_cwnd_bytes: DEFAULT_MIN_CWND_BYTES,
            max_cwnd_bytes: DEFAULT_MAX_CWND_BYTES,
            initial_ssthresh_bytes: DEFAULT_INITIAL_SSTHRESH_BYTES,
            backoff_permille: DEFAULT_CWND_BACKOFF_PERMILLE,
            rtt_inflation_threshold_permille: DEFAULT_RTT_INFLATION_THRESHOLD_PERMILLE,
        }
    }
}

impl CwndConfig {
    /// Validates that all configuration bounds are well-formed and cannot cause division by zero.
    pub fn validate(&self) -> Result<(), CwndError> {
        if self.mss_bytes == 0
            || self.min_cwnd_bytes == 0
            || self.initial_cwnd_bytes < self.min_cwnd_bytes
            || self.initial_cwnd_bytes > self.max_cwnd_bytes
            || self.initial_ssthresh_bytes < self.min_cwnd_bytes
            || self.backoff_permille == 0
            || self.backoff_permille >= CWND_PERMILLE_SCALE
            || self.rtt_inflation_threshold_permille <= CWND_PERMILLE_SCALE
        {
            return Err(CwndError::InvalidConfig);
        }
        Ok(())
    }
}

/// Errors returned by [`CongestionCwndController`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CwndError {
    /// One or more [`CwndConfig`] parameters violate required bounds.
    InvalidConfig,
    /// The referenced peer is not registered in the controller.
    UnknownPeer(NetPeerId),
    /// Sending the packet would exceed the peer's currently available congestion window.
    WindowExceeded {
        /// Target peer identifier.
        peer: NetPeerId,
        /// Requested packet size in bytes.
        requested_bytes: u64,
        /// Remaining available window in bytes before the send attempt.
        available_window_bytes: u64,
    },
}

impl fmt::Display for CwndError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "invalid congestion window configuration"),
            Self::UnknownPeer(peer) => write!(f, "unknown network peer {peer}"),
            Self::WindowExceeded {
                peer,
                requested_bytes,
                available_window_bytes,
            } => write!(
                f,
                "congestion window exceeded for {peer}: requested {requested_bytes} bytes, available {available_window_bytes} bytes"
            ),
        }
    }
}

impl Error for CwndError {}

/// Immutable telemetry snapshot of a single peer's congestion control state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCwndSnapshot {
    /// Current congestion control phase.
    pub phase: CongestionPhase,
    /// Current congestion window in bytes.
    pub cwnd_bytes: u64,
    /// Current slow-start threshold in bytes.
    pub ssthresh_bytes: u64,
    /// Current unacknowledged bytes in flight.
    pub bytes_in_flight: u64,
    /// Remaining bytes that may be transmitted immediately (`cwnd_bytes - bytes_in_flight`).
    pub available_window_bytes: u64,
    /// Minimum observed RTT in milliseconds, if at least one ACK sample has been recorded.
    pub min_rtt_ms: Option<u64>,
    /// Integer EWMA smoothed RTT in milliseconds.
    pub smoothed_rtt_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerCwndState {
    phase: CongestionPhase,
    cwnd_bytes: u64,
    ssthresh_bytes: u64,
    bytes_in_flight: u64,
    min_rtt_ms: Option<u64>,
    smoothed_rtt_ms: u64,
    recovery_cooldown_until_ms: u64,
}

impl PeerCwndState {
    fn new(config: &CwndConfig) -> Self {
        let phase = if config.initial_cwnd_bytes >= config.initial_ssthresh_bytes {
            CongestionPhase::CongestionAvoidance
        } else {
            CongestionPhase::SlowStart
        };
        Self {
            phase,
            cwnd_bytes: config.initial_cwnd_bytes,
            ssthresh_bytes: config.initial_ssthresh_bytes,
            bytes_in_flight: 0,
            min_rtt_ms: None,
            smoothed_rtt_ms: 0,
            recovery_cooldown_until_ms: 0,
        }
    }

    #[must_use]
    fn available_window_bytes(&self) -> u64 {
        self.cwnd_bytes.saturating_sub(self.bytes_in_flight)
    }

    #[must_use]
    fn snapshot(&self) -> PeerCwndSnapshot {
        PeerCwndSnapshot {
            phase: self.phase,
            cwnd_bytes: self.cwnd_bytes,
            ssthresh_bytes: self.ssthresh_bytes,
            bytes_in_flight: self.bytes_in_flight,
            available_window_bytes: self.available_window_bytes(),
            min_rtt_ms: self.min_rtt_ms,
            smoothed_rtt_ms: self.smoothed_rtt_ms,
        }
    }

    fn apply_multiplicative_backoff(
        &mut self,
        config: &CwndConfig,
        target_phase: CongestionPhase,
        now_ms: u64,
    ) {
        let reduced_u128 = (u128::from(self.cwnd_bytes) * u128::from(config.backoff_permille))
            / u128::from(CWND_PERMILLE_SCALE);
        let reduced = u64::try_from(reduced_u128)
            .unwrap_or(config.max_cwnd_bytes)
            .clamp(config.min_cwnd_bytes, config.max_cwnd_bytes);
        self.ssthresh_bytes = reduced;
        self.cwnd_bytes = reduced;
        self.phase = target_phase;
        let cooldown_ms = self.smoothed_rtt_ms.max(1);
        self.recovery_cooldown_until_ms = now_ms.saturating_add(cooldown_ms);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CongestionCwndPieSnapshot {
    config: CwndConfig,
    peers: BTreeMap<NetPeerId, PeerCwndState>,
}

/// Deterministic multi-peer congestion window (CWND) adaptive controller.
///
/// Maintains independent `SlowStart`, `CongestionAvoidance`, and `FastRecovery`
/// state machines per [`NetPeerId`] using pure integer arithmetic (`u64`/`u128`)
/// and deterministic `BTreeMap` storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CongestionCwndController {
    config: CwndConfig,
    peers: BTreeMap<NetPeerId, PeerCwndState>,
    pie_snapshot: Option<Box<CongestionCwndPieSnapshot>>,
}

impl CongestionCwndController {
    /// Creates a new [`CongestionCwndController`] after validating `config`.
    pub fn new(config: CwndConfig) -> Result<Self, CwndError> {
        config.validate()?;
        Ok(Self {
            config,
            peers: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable configuration used by this controller.
    #[must_use]
    pub const fn config(&self) -> CwndConfig {
        self.config
    }

    /// Returns the number of currently registered peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Registers a peer with initial congestion window parameters.
    ///
    /// Calling this for an already registered peer is a no-op so active state is preserved.
    pub fn register_peer(&mut self, peer: NetPeerId) {
        self.peers
            .entry(peer)
            .or_insert_with(|| PeerCwndState::new(&self.config));
    }

    /// Removes a peer and its congestion state, returning `true` if the peer existed.
    pub fn unregister_peer(&mut self, peer: NetPeerId) -> bool {
        self.peers.remove(&peer).is_some()
    }

    /// Returns `true` if `peer` is registered and has at least `packet_bytes` of available window.
    #[must_use]
    pub fn can_send_bytes(&self, peer: NetPeerId, packet_bytes: u64) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|state| packet_bytes <= state.available_window_bytes())
    }

    /// Accounts for `packet_bytes` transmitted to `peer`, advancing `bytes_in_flight`.
    pub fn on_packet_sent(&mut self, peer: NetPeerId, packet_bytes: u64) -> Result<(), CwndError> {
        let state = self
            .peers
            .get_mut(&peer)
            .ok_or(CwndError::UnknownPeer(peer))?;
        let available = state.available_window_bytes();
        if packet_bytes > available {
            return Err(CwndError::WindowExceeded {
                peer,
                requested_bytes: packet_bytes,
                available_window_bytes: available,
            });
        }
        state.bytes_in_flight = state.bytes_in_flight.saturating_add(packet_bytes);
        Ok(())
    }

    /// Processes an acknowledgment for `acked_bytes` with measured `rtt_sample_ms` at `now_ms`.
    pub fn on_ack(
        &mut self,
        peer: NetPeerId,
        acked_bytes: u64,
        rtt_sample_ms: u64,
        now_ms: u64,
    ) -> Result<PeerCwndSnapshot, CwndError> {
        let config = self.config;
        let state = self
            .peers
            .get_mut(&peer)
            .ok_or(CwndError::UnknownPeer(peer))?;

        state.bytes_in_flight = state.bytes_in_flight.saturating_sub(acked_bytes);

        match state.min_rtt_ms {
            None => {
                state.min_rtt_ms = Some(rtt_sample_ms);
                state.smoothed_rtt_ms = rtt_sample_ms;
            }
            Some(prev_min) => {
                state.min_rtt_ms = Some(prev_min.min(rtt_sample_ms));
                let ewma_u128 =
                    (u128::from(state.smoothed_rtt_ms) * 7 + u128::from(rtt_sample_ms)) / 8;
                state.smoothed_rtt_ms = u64::try_from(ewma_u128).unwrap_or(u64::MAX);
            }
        }

        let min_rtt = state.min_rtt_ms.unwrap_or(0);
        let rtt_inflated = min_rtt > 0
            && u128::from(state.smoothed_rtt_ms) * u128::from(CWND_PERMILLE_SCALE)
                >= u128::from(min_rtt) * u128::from(config.rtt_inflation_threshold_permille);

        if rtt_inflated {
            if now_ms >= state.recovery_cooldown_until_ms {
                state.apply_multiplicative_backoff(
                    &config,
                    CongestionPhase::CongestionAvoidance,
                    now_ms,
                );
            }
            return Ok(state.snapshot());
        }

        if state.phase == CongestionPhase::FastRecovery {
            if now_ms < state.recovery_cooldown_until_ms {
                return Ok(state.snapshot());
            }
            state.phase = CongestionPhase::CongestionAvoidance;
        }

        match state.phase {
            CongestionPhase::SlowStart => {
                state.cwnd_bytes = state
                    .cwnd_bytes
                    .saturating_add(acked_bytes)
                    .clamp(config.min_cwnd_bytes, config.max_cwnd_bytes);
                if state.cwnd_bytes >= state.ssthresh_bytes {
                    state.phase = CongestionPhase::CongestionAvoidance;
                }
            }
            CongestionPhase::CongestionAvoidance => {
                if acked_bytes > 0 {
                    let denom = u128::from(state.cwnd_bytes.max(1));
                    let raw_inc = (u128::from(config.mss_bytes) * u128::from(acked_bytes)) / denom;
                    let inc_u128 = raw_inc.max(1);
                    let inc = u64::try_from(inc_u128).unwrap_or(u64::MAX);
                    state.cwnd_bytes = state
                        .cwnd_bytes
                        .saturating_add(inc)
                        .clamp(config.min_cwnd_bytes, config.max_cwnd_bytes);
                }
            }
            CongestionPhase::FastRecovery => {}
        }

        Ok(state.snapshot())
    }

    /// Processes a packet loss indication for `lost_bytes` at `now_ms`.
    pub fn on_loss(
        &mut self,
        peer: NetPeerId,
        lost_bytes: u64,
        now_ms: u64,
    ) -> Result<PeerCwndSnapshot, CwndError> {
        let config = self.config;
        let state = self
            .peers
            .get_mut(&peer)
            .ok_or(CwndError::UnknownPeer(peer))?;

        state.bytes_in_flight = state.bytes_in_flight.saturating_sub(lost_bytes);

        if state.phase != CongestionPhase::FastRecovery
            || now_ms >= state.recovery_cooldown_until_ms
        {
            state.apply_multiplicative_backoff(&config, CongestionPhase::FastRecovery, now_ms);
        }

        Ok(state.snapshot())
    }

    /// Processes a retransmission timeout (RTO) for `peer` at `now_ms`.
    ///
    /// Halves `ssthresh_bytes` (floored at `min_cwnd_bytes`), resets `cwnd_bytes` to
    /// `min_cwnd_bytes`, clears unacknowledged `bytes_in_flight`, and returns to
    /// [`CongestionPhase::SlowStart`].
    pub fn on_timeout(
        &mut self,
        peer: NetPeerId,
        now_ms: u64,
    ) -> Result<PeerCwndSnapshot, CwndError> {
        let config = self.config;
        let state = self
            .peers
            .get_mut(&peer)
            .ok_or(CwndError::UnknownPeer(peer))?;

        state.bytes_in_flight = 0;
        state.ssthresh_bytes = (state.cwnd_bytes / 2).max(config.min_cwnd_bytes);
        state.cwnd_bytes = config.min_cwnd_bytes;
        state.phase = CongestionPhase::SlowStart;
        state.recovery_cooldown_until_ms = now_ms;

        Ok(state.snapshot())
    }

    /// Returns the current congestion control snapshot for `peer`, if registered.
    #[must_use]
    pub fn peer_snapshot(&self, peer: NetPeerId) -> Option<PeerCwndSnapshot> {
        self.peers.get(&peer).map(PeerCwndState::snapshot)
    }

    /// Computes a domain-separated BLAKE3 digest of the controller configuration and all peer states.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(CONGESTION_CWND_CONTROLLER_HASH_DOMAIN);
        hasher.write_u64(self.config.mss_bytes);
        hasher.write_u64(self.config.initial_cwnd_bytes);
        hasher.write_u64(self.config.min_cwnd_bytes);
        hasher.write_u64(self.config.max_cwnd_bytes);
        hasher.write_u64(self.config.initial_ssthresh_bytes);
        hasher.write_u32(self.config.backoff_permille);
        hasher.write_u32(self.config.rtt_inflation_threshold_permille);
        hasher.write_u64(self.peers.len() as u64);

        for (peer, state) in &self.peers {
            hasher.write_u64(peer.0);
            hasher.write_bytes(&[state.phase.as_u8()]);
            hasher.write_u64(state.cwnd_bytes);
            hasher.write_u64(state.ssthresh_bytes);
            hasher.write_u64(state.bytes_in_flight);
            write_opt_u64(&mut hasher, state.min_rtt_ms);
            hasher.write_u64(state.smoothed_rtt_ms);
            hasher.write_u64(state.recovery_cooldown_until_ms);
        }

        hasher.finalize()
    }

    /// Clears all registered peer states for Play-In-Editor (PIE) reset while retaining [`CwndConfig`].
    pub fn reset_for_pie(&mut self) {
        self.peers.clear();
    }
}

impl PieParticipant for CongestionCwndController {
    fn participant_name(&self) -> &'static str {
        "net_congestion_cwnd_controller"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(CongestionCwndPieSnapshot {
            config: self.config,
            peers: self.peers.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.peers = snapshot.peers;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    hasher.write_bool(value.is_some());
    hasher.write_u64(value.unwrap_or(0));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_illegal_parameters() {
        let base = CwndConfig::default();
        assert_eq!(base.validate(), Ok(()));

        let cases = [
            CwndConfig {
                mss_bytes: 0,
                ..base
            },
            CwndConfig {
                min_cwnd_bytes: 0,
                ..base
            },
            CwndConfig {
                initial_cwnd_bytes: base.min_cwnd_bytes - 1,
                ..base
            },
            CwndConfig {
                initial_cwnd_bytes: base.max_cwnd_bytes + 1,
                ..base
            },
            CwndConfig {
                initial_ssthresh_bytes: base.min_cwnd_bytes - 1,
                ..base
            },
            CwndConfig {
                backoff_permille: 0,
                ..base
            },
            CwndConfig {
                backoff_permille: CWND_PERMILLE_SCALE,
                ..base
            },
            CwndConfig {
                rtt_inflation_threshold_permille: CWND_PERMILLE_SCALE,
                ..base
            },
        ];

        for invalid in cases {
            assert_eq!(
                CongestionCwndController::new(invalid),
                Err(CwndError::InvalidConfig)
            );
        }
    }

    #[test]
    fn slow_start_transitions_to_congestion_avoidance_at_ssthresh() {
        let config = CwndConfig {
            mss_bytes: 1_000,
            initial_cwnd_bytes: 4_000,
            min_cwnd_bytes: 2_000,
            max_cwnd_bytes: 100_000,
            initial_ssthresh_bytes: 6_000,
            backoff_permille: 500,
            rtt_inflation_threshold_permille: 2_000,
        };
        let mut ctrl = CongestionCwndController::new(config).expect("valid config");
        let peer = NetPeerId::new(1);
        ctrl.register_peer(peer);

        ctrl.on_packet_sent(peer, 2_000).expect("within window");
        let snap1 = ctrl.on_ack(peer, 2_000, 40, 100).expect("ack succeeds");
        assert_eq!(snap1.cwnd_bytes, 6_000);
        assert_eq!(snap1.phase, CongestionPhase::CongestionAvoidance);
        assert_eq!(snap1.bytes_in_flight, 0);
        assert_eq!(snap1.min_rtt_ms, Some(40));
        assert_eq!(snap1.smoothed_rtt_ms, 40);

        ctrl.on_packet_sent(peer, 3_000).expect("within window");
        let snap2 = ctrl.on_ack(peer, 3_000, 40, 140).expect("ack succeeds");
        // Congestion avoidance increment: (1_000 * 3_000) / 6_000 = 500
        assert_eq!(snap2.cwnd_bytes, 6_500);
        assert_eq!(snap2.phase, CongestionPhase::CongestionAvoidance);
    }

    #[test]
    fn loss_and_timeout_enforce_backoff_and_floor_invariants() {
        let config = CwndConfig {
            mss_bytes: 1_000,
            initial_cwnd_bytes: 10_000,
            min_cwnd_bytes: 2_000,
            max_cwnd_bytes: 50_000,
            initial_ssthresh_bytes: 40_000,
            backoff_permille: 500,
            rtt_inflation_threshold_permille: 2_000,
        };
        let mut ctrl = CongestionCwndController::new(config).expect("valid config");
        let peer = NetPeerId::new(7);
        ctrl.register_peer(peer);

        ctrl.on_packet_sent(peer, 4_000).expect("send");
        let _ = ctrl.on_ack(peer, 2_000, 50, 100).expect("ack");
        // cwnd is now 12_000, bytes_in_flight = 2_000, smoothed_rtt = 50.
        let loss_snap = ctrl.on_loss(peer, 1_000, 120).expect("loss");
        assert_eq!(loss_snap.phase, CongestionPhase::FastRecovery);
        assert_eq!(loss_snap.cwnd_bytes, 6_000);
        assert_eq!(loss_snap.ssthresh_bytes, 6_000);
        assert_eq!(loss_snap.bytes_in_flight, 1_000);

        // Second loss within cooldown (120 + 50 = 170) should not halve cwnd again.
        let loss_snap2 = ctrl.on_loss(peer, 5_000, 130).expect("loss in cooldown");
        assert_eq!(loss_snap2.cwnd_bytes, 6_000);
        assert_eq!(loss_snap2.bytes_in_flight, 0);

        // Timeout halves ssthresh from current cwnd (6_000 / 2 = 3_000) and resets cwnd to min_cwnd.
        let to_snap = ctrl.on_timeout(peer, 200).expect("timeout");
        assert_eq!(to_snap.phase, CongestionPhase::SlowStart);
        assert_eq!(to_snap.ssthresh_bytes, 3_000);
        assert_eq!(to_snap.cwnd_bytes, 2_000);
        assert_eq!(to_snap.bytes_in_flight, 0);
        assert_eq!(to_snap.available_window_bytes, 2_000);
    }

    #[test]
    fn duplicate_ack_and_large_u64_values_never_underflow_or_overflow() {
        let config = CwndConfig {
            mss_bytes: u64::MAX / 4,
            initial_cwnd_bytes: u64::MAX / 2,
            min_cwnd_bytes: 1_000,
            max_cwnd_bytes: u64::MAX - 1,
            initial_ssthresh_bytes: u64::MAX / 2,
            backoff_permille: 700,
            rtt_inflation_threshold_permille: 1_500,
        };
        let mut ctrl = CongestionCwndController::new(config).expect("valid config");
        let peer = NetPeerId::new(99);
        ctrl.register_peer(peer);

        // Duplicate ACK when bytes_in_flight == 0 must saturate to 0 and never panic.
        let snap = ctrl
            .on_ack(peer, u64::MAX / 2, 20, 10)
            .expect("u128 arithmetic avoids overflow");
        assert_eq!(snap.bytes_in_flight, 0);
        assert!(snap.cwnd_bytes >= config.min_cwnd_bytes);
        assert!(snap.cwnd_bytes <= config.max_cwnd_bytes);

        let loss = ctrl
            .on_loss(peer, u64::MAX, 20)
            .expect("u128 backoff avoids overflow");
        assert_eq!(loss.bytes_in_flight, 0);
        assert!(loss.cwnd_bytes >= config.min_cwnd_bytes);
        assert!(loss.cwnd_bytes <= config.max_cwnd_bytes);
    }

    #[test]
    fn rtt_inflation_triggers_bufferbloat_backoff() {
        let config = CwndConfig {
            mss_bytes: 1_000,
            initial_cwnd_bytes: 10_000,
            min_cwnd_bytes: 2_000,
            max_cwnd_bytes: 100_000,
            initial_ssthresh_bytes: 50_000,
            backoff_permille: 750,
            rtt_inflation_threshold_permille: 1_500,
        };
        let mut ctrl = CongestionCwndController::new(config).expect("valid config");
        let peer = NetPeerId::new(3);
        ctrl.register_peer(peer);

        let _ = ctrl.on_ack(peer, 1_000, 20, 100).expect("baseline rtt");
        // Drive smoothed RTT well above 1.5 * 20ms = 30ms.
        let mut last = ctrl.peer_snapshot(peer).expect("snapshot");
        for step in 1..=10_u64 {
            last = ctrl
                .on_ack(peer, 1_000, 100, 100 + step * 50)
                .expect("inflated rtt ack");
        }
        assert_eq!(last.phase, CongestionPhase::CongestionAvoidance);
        assert!(last.cwnd_bytes < 11_000);
        assert_eq!(last.min_rtt_ms, Some(20));
    }

    #[test]
    fn reset_for_pie_clears_peers_and_restores_initial_hash() {
        let mut ctrl = CongestionCwndController::new(CwndConfig::default()).expect("default");
        let empty_hash = ctrl.state_hash();

        ctrl.register_peer(NetPeerId::new(10));
        ctrl.on_packet_sent(NetPeerId::new(10), 1_200)
            .expect("send");
        assert_ne!(ctrl.state_hash(), empty_hash);

        ctrl.reset_for_pie();
        assert_eq!(ctrl.peer_count(), 0);
        assert_eq!(ctrl.peer_snapshot(NetPeerId::new(10)), None);
        assert_eq!(ctrl.state_hash(), empty_hash);
    }
}
