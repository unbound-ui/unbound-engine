use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const PEER_HEARTBEAT_TIMEOUT_MONITOR_HASH_DOMAIN: &[u8] =
    b"unbound.net.peer_heartbeat_timeout_monitor.v1";

pub const DEFAULT_PING_INTERVAL_MS: u32 = 500;
pub const DEFAULT_SUSPECT_AFTER_MS: u32 = 1_500;
pub const DEFAULT_GRACE_AFTER_MS: u32 = 3_000;
pub const DEFAULT_DISCONNECT_AFTER_MS: u32 = 6_000;
pub const DEFAULT_RTT_WINDOW_SIZE: usize = 9;
pub const DEFAULT_MAX_PENDING_PINGS: usize = 8;
pub const DEFAULT_MAX_PEERS: usize = 64;

pub const MAX_ALLOWED_RTT_WINDOW_SIZE: usize = 64;
pub const MAX_ALLOWED_PENDING_PINGS: usize = 64;
pub const MAX_ALLOWED_PEERS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeartbeatSeq(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerLivenessState {
    Healthy,
    Suspect,
    Grace,
    Disconnected,
}

impl PeerLivenessState {
    const fn discriminant(self) -> u32 {
        match self {
            Self::Healthy => 0,
            Self::Suspect => 1,
            Self::Grace => 2,
            Self::Disconnected => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatConfigError {
    ZeroPingInterval,
    ZeroSuspectThreshold,
    InvalidTimeoutThresholds {
        suspect_after_ms: u32,
        grace_after_ms: u32,
        disconnect_after_ms: u32,
    },
    ZeroRttWindowSize,
    RttWindowSizeExceedsLimit {
        requested: usize,
        limit: usize,
    },
    ZeroMaxPendingPings,
    MaxPendingPingsExceedsLimit {
        requested: usize,
        limit: usize,
    },
    ZeroMaxPeers,
    MaxPeersExceedsLimit {
        requested: usize,
        limit: usize,
    },
}

impl fmt::Display for HeartbeatConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroPingInterval => write!(f, "ping_interval_ms must be greater than 0"),
            Self::ZeroSuspectThreshold => write!(f, "suspect_after_ms must be greater than 0"),
            Self::InvalidTimeoutThresholds {
                suspect_after_ms,
                grace_after_ms,
                disconnect_after_ms,
            } => write!(
                f,
                "timeout thresholds must satisfy suspect_after_ms ({suspect_after_ms}) < grace_after_ms ({grace_after_ms}) < disconnect_after_ms ({disconnect_after_ms})"
            ),
            Self::ZeroRttWindowSize => write!(f, "rtt_window_size must be at least 1"),
            Self::RttWindowSizeExceedsLimit { requested, limit } => write!(
                f,
                "rtt_window_size ({requested}) exceeds hard limit ({limit})"
            ),
            Self::ZeroMaxPendingPings => write!(f, "max_pending_pings must be at least 1"),
            Self::MaxPendingPingsExceedsLimit { requested, limit } => write!(
                f,
                "max_pending_pings ({requested}) exceeds hard limit ({limit})"
            ),
            Self::ZeroMaxPeers => write!(f, "max_peers must be at least 1"),
            Self::MaxPeersExceedsLimit { requested, limit } => {
                write!(f, "max_peers ({requested}) exceeds hard limit ({limit})")
            }
        }
    }
}

impl Error for HeartbeatConfigError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatConfig {
    pub ping_interval_ms: u32,
    pub suspect_after_ms: u32,
    pub grace_after_ms: u32,
    pub disconnect_after_ms: u32,
    pub rtt_window_size: usize,
    pub max_pending_pings: usize,
    pub max_peers: usize,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            ping_interval_ms: DEFAULT_PING_INTERVAL_MS,
            suspect_after_ms: DEFAULT_SUSPECT_AFTER_MS,
            grace_after_ms: DEFAULT_GRACE_AFTER_MS,
            disconnect_after_ms: DEFAULT_DISCONNECT_AFTER_MS,
            rtt_window_size: DEFAULT_RTT_WINDOW_SIZE,
            max_pending_pings: DEFAULT_MAX_PENDING_PINGS,
            max_peers: DEFAULT_MAX_PEERS,
        }
    }
}

impl HeartbeatConfig {
    pub const fn validate(&self) -> Result<(), HeartbeatConfigError> {
        if self.ping_interval_ms == 0 {
            return Err(HeartbeatConfigError::ZeroPingInterval);
        }
        if self.suspect_after_ms == 0 {
            return Err(HeartbeatConfigError::ZeroSuspectThreshold);
        }
        if !(self.suspect_after_ms < self.grace_after_ms
            && self.grace_after_ms < self.disconnect_after_ms)
        {
            return Err(HeartbeatConfigError::InvalidTimeoutThresholds {
                suspect_after_ms: self.suspect_after_ms,
                grace_after_ms: self.grace_after_ms,
                disconnect_after_ms: self.disconnect_after_ms,
            });
        }
        if self.rtt_window_size == 0 {
            return Err(HeartbeatConfigError::ZeroRttWindowSize);
        }
        if self.rtt_window_size > MAX_ALLOWED_RTT_WINDOW_SIZE {
            return Err(HeartbeatConfigError::RttWindowSizeExceedsLimit {
                requested: self.rtt_window_size,
                limit: MAX_ALLOWED_RTT_WINDOW_SIZE,
            });
        }
        if self.max_pending_pings == 0 {
            return Err(HeartbeatConfigError::ZeroMaxPendingPings);
        }
        if self.max_pending_pings > MAX_ALLOWED_PENDING_PINGS {
            return Err(HeartbeatConfigError::MaxPendingPingsExceedsLimit {
                requested: self.max_pending_pings,
                limit: MAX_ALLOWED_PENDING_PINGS,
            });
        }
        if self.max_peers == 0 {
            return Err(HeartbeatConfigError::ZeroMaxPeers);
        }
        if self.max_peers > MAX_ALLOWED_PEERS {
            return Err(HeartbeatConfigError::MaxPeersExceedsLimit {
                requested: self.max_peers,
                limit: MAX_ALLOWED_PEERS,
            });
        }
        Ok(())
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.ping_interval_ms);
        hasher.write_u32(self.suspect_after_ms);
        hasher.write_u32(self.grace_after_ms);
        hasher.write_u32(self.disconnect_after_ms);
        hasher.write_u64(self.rtt_window_size as u64);
        hasher.write_u64(self.max_pending_pings as u64);
        hasher.write_u64(self.max_peers as u64);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatEvent {
    SendPing {
        peer: PeerId,
        seq: HeartbeatSeq,
    },
    StateChanged {
        peer: PeerId,
        from: PeerLivenessState,
        to: PeerLivenessState,
    },
    RttUpdated {
        peer: PeerId,
        median_rtt_ms: u32,
        jitter_ms: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingPing {
    seq: HeartbeatSeq,
    sent_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerHeartbeatEntry {
    state: PeerLivenessState,
    pending_recovery_from: Option<PeerLivenessState>,
    last_activity_ms: u64,
    next_ping_at_ms: u64,
    next_ping_seq: u32,
    pending_pings: VecDeque<PendingPing>,
    rtt_samples: VecDeque<u32>,
    median_rtt_ms: Option<u32>,
    jitter_ms: u32,
}

impl PeerHeartbeatEntry {
    fn new(now_ms: u64, ping_interval_ms: u32, rtt_window_size: usize, max_pending: usize) -> Self {
        Self {
            state: PeerLivenessState::Healthy,
            pending_recovery_from: None,
            last_activity_ms: now_ms,
            next_ping_at_ms: now_ms.saturating_add(u64::from(ping_interval_ms)),
            next_ping_seq: 1,
            pending_pings: VecDeque::with_capacity(max_pending),
            rtt_samples: VecDeque::with_capacity(rtt_window_size),
            median_rtt_ms: None,
            jitter_ms: 0,
        }
    }

    fn record_rtt_sample(&mut self, rtt_ms: u32, window_size: usize) -> (u32, u32) {
        while self.rtt_samples.len() >= window_size {
            self.rtt_samples.pop_front();
        }
        self.rtt_samples.push_back(rtt_ms);

        let median = integer_median_deque(&self.rtt_samples);
        let jitter = integer_mad_deque(&self.rtt_samples, median);
        self.median_rtt_ms = Some(median);
        self.jitter_ms = jitter;
        (median, jitter)
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.state.discriminant());
        match self.pending_recovery_from {
            None => hasher.write_u32(0),
            Some(prev) => {
                hasher.write_u32(1);
                hasher.write_u32(prev.discriminant());
            }
        }
        hasher.write_u64(self.last_activity_ms);
        hasher.write_u64(self.next_ping_at_ms);
        hasher.write_u32(self.next_ping_seq);
        hasher.write_u64(self.pending_pings.len() as u64);
        for pending in &self.pending_pings {
            hasher.write_u32(pending.seq.0);
            hasher.write_u64(pending.sent_at_ms);
        }
        hasher.write_u64(self.rtt_samples.len() as u64);
        for &sample in &self.rtt_samples {
            hasher.write_u32(sample);
        }
        match self.median_rtt_ms {
            None => hasher.write_u32(0),
            Some(median) => {
                hasher.write_u32(1);
                hasher.write_u32(median);
            }
        }
        hasher.write_u32(self.jitter_ms);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct HeartbeatMonitorRuntimeState {
    now_ms: u64,
    peers: BTreeMap<PeerId, PeerHeartbeatEntry>,
}

impl HeartbeatMonitorRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.now_ms);
        hasher.write_u64(self.peers.len() as u64);
        for (&peer_id, entry) in &self.peers {
            hasher.write_u64(peer_id.0);
            entry.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone)]
struct PeerHeartbeatMonitorPieSnapshot {
    config: HeartbeatConfig,
    runtime: HeartbeatMonitorRuntimeState,
}

#[derive(Debug, Clone)]
pub struct PeerHeartbeatTimeoutMonitor {
    config: HeartbeatConfig,
    runtime: HeartbeatMonitorRuntimeState,
    pie_snapshot: Option<Box<PeerHeartbeatMonitorPieSnapshot>>,
}

impl PeerHeartbeatTimeoutMonitor {
    pub fn new(config: HeartbeatConfig) -> Result<Self, HeartbeatConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            runtime: HeartbeatMonitorRuntimeState::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> HeartbeatConfig {
        self.config
    }

    #[must_use]
    pub const fn now_ms(&self) -> u64 {
        self.runtime.now_ms
    }

    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.runtime.peers.len()
    }

    pub fn register_peer(&mut self, peer: PeerId) -> bool {
        if self.runtime.peers.contains_key(&peer) {
            return false;
        }
        if self.runtime.peers.len() >= self.config.max_peers {
            return false;
        }
        let entry = PeerHeartbeatEntry::new(
            self.runtime.now_ms,
            self.config.ping_interval_ms,
            self.config.rtt_window_size,
            self.config.max_pending_pings,
        );
        self.runtime.peers.insert(peer, entry);
        true
    }

    pub fn unregister_peer(&mut self, peer: PeerId) -> bool {
        self.runtime.peers.remove(&peer).is_some()
    }

    pub fn on_pong(&mut self, peer: PeerId, seq: HeartbeatSeq) -> Option<HeartbeatEvent> {
        let now_ms = self.runtime.now_ms;
        let window_size = self.config.rtt_window_size;
        let entry = self.runtime.peers.get_mut(&peer)?;
        if entry.state == PeerLivenessState::Disconnected {
            return None;
        }

        let pos = entry.pending_pings.iter().position(|p| p.seq == seq)?;
        let pending = entry.pending_pings.remove(pos)?;

        let rtt_ms = u32::try_from(now_ms.saturating_sub(pending.sent_at_ms)).unwrap_or(u32::MAX);
        entry.last_activity_ms = now_ms;
        if entry.state != PeerLivenessState::Healthy {
            if entry.pending_recovery_from.is_none() {
                entry.pending_recovery_from = Some(entry.state);
            }
            entry.state = PeerLivenessState::Healthy;
        }

        let (median_rtt_ms, jitter_ms) = entry.record_rtt_sample(rtt_ms, window_size);
        Some(HeartbeatEvent::RttUpdated {
            peer,
            median_rtt_ms,
            jitter_ms,
        })
    }

    pub fn on_activity(&mut self, peer: PeerId) {
        let now_ms = self.runtime.now_ms;
        let Some(entry) = self.runtime.peers.get_mut(&peer) else {
            return;
        };
        if entry.state == PeerLivenessState::Disconnected {
            return;
        }
        entry.last_activity_ms = now_ms;
        if entry.state != PeerLivenessState::Healthy {
            if entry.pending_recovery_from.is_none() {
                entry.pending_recovery_from = Some(entry.state);
            }
            entry.state = PeerLivenessState::Healthy;
        }
    }

    pub fn tick(&mut self, dt_ms: u32) -> Vec<HeartbeatEvent> {
        self.runtime.now_ms = self.runtime.now_ms.saturating_add(u64::from(dt_ms));
        let now_ms = self.runtime.now_ms;
        let ping_interval_ms = u64::from(self.config.ping_interval_ms);
        let suspect_after_ms = u64::from(self.config.suspect_after_ms);
        let grace_after_ms = u64::from(self.config.grace_after_ms);
        let disconnect_after_ms = u64::from(self.config.disconnect_after_ms);
        let max_pending_pings = self.config.max_pending_pings;

        let mut events = Vec::new();
        for (&peer, entry) in &mut self.runtime.peers {
            if entry.state == PeerLivenessState::Disconnected {
                continue;
            }

            if let Some(prev_state) = entry.pending_recovery_from.take() {
                events.push(HeartbeatEvent::StateChanged {
                    peer,
                    from: prev_state,
                    to: PeerLivenessState::Healthy,
                });
            }

            let silence_ms = now_ms.saturating_sub(entry.last_activity_ms);
            let target_state = if silence_ms >= disconnect_after_ms {
                PeerLivenessState::Disconnected
            } else if silence_ms >= grace_after_ms {
                PeerLivenessState::Grace
            } else if silence_ms >= suspect_after_ms {
                PeerLivenessState::Suspect
            } else {
                PeerLivenessState::Healthy
            };

            if target_state != entry.state {
                let from = entry.state;
                entry.state = target_state;
                events.push(HeartbeatEvent::StateChanged {
                    peer,
                    from,
                    to: target_state,
                });
                if target_state == PeerLivenessState::Disconnected {
                    entry.pending_pings.clear();
                    continue;
                }
            }

            while let Some(front) = entry.pending_pings.front() {
                if now_ms.saturating_sub(front.sent_at_ms) >= disconnect_after_ms {
                    entry.pending_pings.pop_front();
                } else {
                    break;
                }
            }

            if now_ms >= entry.next_ping_at_ms {
                let seq = HeartbeatSeq(entry.next_ping_seq);
                let next_seq = entry.next_ping_seq.wrapping_add(1);
                entry.next_ping_seq = if next_seq == 0 { 1 } else { next_seq };

                while entry.pending_pings.len() >= max_pending_pings {
                    entry.pending_pings.pop_front();
                }
                entry.pending_pings.push_back(PendingPing {
                    seq,
                    sent_at_ms: now_ms,
                });
                entry.next_ping_at_ms = now_ms.saturating_add(ping_interval_ms);
                events.push(HeartbeatEvent::SendPing { peer, seq });
            }
        }

        events
    }

    #[must_use]
    pub fn peer_state(&self, peer: PeerId) -> Option<PeerLivenessState> {
        self.runtime.peers.get(&peer).map(|entry| entry.state)
    }

    #[must_use]
    pub fn median_rtt_ms(&self, peer: PeerId) -> Option<u32> {
        self.runtime
            .peers
            .get(&peer)
            .and_then(|entry| entry.median_rtt_ms)
    }

    #[must_use]
    pub fn jitter_ms(&self, peer: PeerId) -> Option<u32> {
        self.runtime
            .peers
            .get(&peer)
            .filter(|entry| entry.median_rtt_ms.is_some())
            .map(|entry| entry.jitter_ms)
    }

    #[must_use]
    pub fn pending_ping_count(&self, peer: PeerId) -> Option<usize> {
        self.runtime
            .peers
            .get(&peer)
            .map(|entry| entry.pending_pings.len())
    }

    #[must_use]
    pub fn last_activity_ms(&self, peer: PeerId) -> Option<u64> {
        self.runtime
            .peers
            .get(&peer)
            .map(|entry| entry.last_activity_ms)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(PEER_HEARTBEAT_TIMEOUT_MONITOR_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.runtime = HeartbeatMonitorRuntimeState::default();
    }
}

impl PieParticipant for PeerHeartbeatTimeoutMonitor {
    fn participant_name(&self) -> &'static str {
        "net_peer_heartbeat_timeout_monitor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(PeerHeartbeatMonitorPieSnapshot {
            config: self.config,
            runtime: self.runtime.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.runtime = snapshot.runtime;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn integer_median_slice(values: &mut [u32]) -> u32 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        let sum = u64::from(values[mid - 1]) + u64::from(values[mid]);
        (sum / 2) as u32
    }
}

fn integer_median_deque(samples: &VecDeque<u32>) -> u32 {
    let mut buf = [0u32; MAX_ALLOWED_RTT_WINDOW_SIZE];
    let len = samples.len().min(MAX_ALLOWED_RTT_WINDOW_SIZE);
    for (dst, &src) in buf.iter_mut().take(len).zip(samples.iter()) {
        *dst = src;
    }
    integer_median_slice(&mut buf[..len])
}

fn integer_mad_deque(samples: &VecDeque<u32>, median: u32) -> u32 {
    let mut buf = [0u32; MAX_ALLOWED_RTT_WINDOW_SIZE];
    let len = samples.len().min(MAX_ALLOWED_RTT_WINDOW_SIZE);
    for (dst, &src) in buf.iter_mut().take(len).zip(samples.iter()) {
        *dst = src.abs_diff(median);
    }
    integer_median_slice(&mut buf[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        let valid = HeartbeatConfig::default();
        assert_eq!(valid.validate(), Ok(()));

        assert_eq!(
            HeartbeatConfig {
                ping_interval_ms: 0,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::ZeroPingInterval)
        );
        assert_eq!(
            HeartbeatConfig {
                suspect_after_ms: 0,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::ZeroSuspectThreshold)
        );
        assert_eq!(
            HeartbeatConfig {
                suspect_after_ms: 2_000,
                grace_after_ms: 2_000,
                disconnect_after_ms: 4_000,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::InvalidTimeoutThresholds {
                suspect_after_ms: 2_000,
                grace_after_ms: 2_000,
                disconnect_after_ms: 4_000,
            })
        );
        assert_eq!(
            HeartbeatConfig {
                suspect_after_ms: 1_000,
                grace_after_ms: 3_000,
                disconnect_after_ms: 3_000,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::InvalidTimeoutThresholds {
                suspect_after_ms: 1_000,
                grace_after_ms: 3_000,
                disconnect_after_ms: 3_000,
            })
        );
        assert_eq!(
            HeartbeatConfig {
                rtt_window_size: 0,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::ZeroRttWindowSize)
        );
        assert_eq!(
            HeartbeatConfig {
                rtt_window_size: MAX_ALLOWED_RTT_WINDOW_SIZE + 1,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::RttWindowSizeExceedsLimit {
                requested: MAX_ALLOWED_RTT_WINDOW_SIZE + 1,
                limit: MAX_ALLOWED_RTT_WINDOW_SIZE,
            })
        );
        assert_eq!(
            HeartbeatConfig {
                max_pending_pings: 0,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::ZeroMaxPendingPings)
        );
        assert_eq!(
            HeartbeatConfig {
                max_peers: 0,
                ..valid
            }
            .validate(),
            Err(HeartbeatConfigError::ZeroMaxPeers)
        );
    }

    #[test]
    fn integer_median_and_mad_resist_outliers() {
        let mut samples = VecDeque::from([40, 42, 38, 41, 9_999]);
        let median = integer_median_deque(&samples);
        assert_eq!(median, 41);
        let mad = integer_mad_deque(&samples, median);
        assert_eq!(mad, 1);

        samples.push_back(43);
        let even_median = integer_median_deque(&samples);
        assert_eq!(even_median, 41);
    }
}
