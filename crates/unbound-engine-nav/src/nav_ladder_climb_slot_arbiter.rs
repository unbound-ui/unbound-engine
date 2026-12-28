use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use unbound_engine_core::PieParticipant;

pub use crate::nav_congestion_reroute_planner::NavAgentId;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_ladder_climb_slot_arbiter.v1";

/// Deterministic identifier for a registered vertical ladder channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LadderChannelId(pub u64);

/// Traversal direction on a vertical ladder channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LadderClimbDirection {
    Up,
    Down,
}

impl LadderClimbDirection {
    /// Returns the opposite climbing direction.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Up => Self::Down,
            Self::Down => Self::Up,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Up => 1,
            Self::Down => 2,
        }
    }
}

/// Configuration for a ladder channel using pure integer units (millimeters and milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LadderChannelConfig {
    /// Total climbable height of the ladder in millimeters (must be `> 0`).
    pub total_height_mm: i64,
    /// Minimum vertical safety spacing between consecutive climbers moving in the same direction in millimeters.
    pub min_safety_spacing_mm: i64,
    /// Maximum concurrent climbers allowed in a single direction (must be `> 0`).
    pub single_direction_capacity: u32,
    /// Maximum total concurrent climbers when bidirectional traffic is enabled.
    ///
    /// - `0`: strictly unidirectional alternating flow (with anti-deadlock & starvation switching).
    /// - `>= 2`: bidirectional traffic allowed up to `single_direction_capacity` per direction and
    ///   `bidirectional_capacity` total across both directions.
    pub bidirectional_capacity: u32,
    /// Wait / stall timeout in milliseconds before triggering yield or starvation-protection direction switch.
    pub yield_timeout_ms: u64,
    /// Maximum total queued agents across both directions on this ladder channel (must be `> 0`).
    pub max_queue_len: u32,
    /// Maximum consecutive grants in the same direction while the opposite direction is waiting
    /// before triggering a starvation-protection drain and direction switch (`0` disables grant-count cap).
    pub max_consecutive_same_dir_grants: u32,
}

impl Default for LadderChannelConfig {
    fn default() -> Self {
        Self {
            total_height_mm: 6_000,
            min_safety_spacing_mm: 1_500,
            single_direction_capacity: 2,
            bidirectional_capacity: 0,
            yield_timeout_ms: 3_000,
            max_queue_len: 8,
            max_consecutive_same_dir_grants: 3,
        }
    }
}

impl LadderChannelConfig {
    /// Returns whether this channel permits concurrent bidirectional climbing.
    #[must_use]
    pub const fn is_bidirectional(&self) -> bool {
        self.bidirectional_capacity >= 2
    }

    /// Validates all integer bounds and invariants on this ladder channel configuration.
    pub fn validate(&self) -> Result<(), LadderClimbError> {
        if self.total_height_mm <= 0 {
            return Err(LadderClimbError::InvalidTotalHeightMm(self.total_height_mm));
        }
        if self.min_safety_spacing_mm <= 0 || self.min_safety_spacing_mm > self.total_height_mm {
            return Err(LadderClimbError::InvalidMinSafetySpacingMm(
                self.min_safety_spacing_mm,
            ));
        }
        if self.single_direction_capacity == 0 {
            return Err(LadderClimbError::ZeroSingleDirectionCapacity);
        }
        if self.bidirectional_capacity == 1 {
            return Err(LadderClimbError::InvalidBidirectionalCapacity(
                self.bidirectional_capacity,
            ));
        }
        if self.yield_timeout_ms == 0 {
            return Err(LadderClimbError::ZeroYieldTimeoutMs);
        }
        if self.max_queue_len == 0 {
            return Err(LadderClimbError::ZeroMaxQueueLen);
        }
        Ok(())
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.total_height_mm.to_le_bytes());
        hasher.update(&self.min_safety_spacing_mm.to_le_bytes());
        hasher.update(&self.single_direction_capacity.to_le_bytes());
        hasher.update(&self.bidirectional_capacity.to_le_bytes());
        hasher.update(&self.yield_timeout_ms.to_le_bytes());
        hasher.update(&self.max_queue_len.to_le_bytes());
        hasher.update(&self.max_consecutive_same_dir_grants.to_le_bytes());
    }
}

/// Request submitted by an agent to acquire a climbing slot on a ladder channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LadderSlotRequest {
    pub agent_id: NavAgentId,
    pub direction: LadderClimbDirection,
    pub priority: u32,
}

/// Reason why an agent yielded or was rejected from a ladder channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LadderYieldReason {
    QueueFull,
    StalledTimeout,
}

/// Immediate arbitration result when an agent requests a ladder climbing slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderSlotDecision {
    Granted {
        channel_id: LadderChannelId,
        direction: LadderClimbDirection,
        initial_height_mm: i64,
    },
    Queued {
        channel_id: LadderChannelId,
        direction: LadderClimbDirection,
        queue_position: u32,
    },
    Yielded {
        channel_id: LadderChannelId,
        reason: LadderYieldReason,
    },
}

/// Outcome of advancing an active climber's vertical height along the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderProgressOutcome {
    Advanced {
        height_mm: i64,
    },
    ClampedBySafetySpacing {
        applied_height_mm: i64,
        blocking_agent_id: NavAgentId,
    },
    Completed {
        exit_height_mm: i64,
    },
}

/// Read-only snapshot of an active climber currently occupying a ladder channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LadderClimberSnapshot {
    pub agent_id: NavAgentId,
    pub direction: LadderClimbDirection,
    pub priority: u32,
    pub height_mm: i64,
    pub entered_time_ms: u64,
    pub last_progress_time_ms: u64,
}

/// Read-only snapshot of a queued agent waiting to enter a ladder channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LadderQueuedAgentSnapshot {
    pub agent_id: NavAgentId,
    pub direction: LadderClimbDirection,
    pub priority: u32,
    pub enqueued_time_ms: u64,
    pub enqueue_seq: u64,
    pub queue_position: u32,
}

/// Cumulative per-channel arbitration statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LadderChannelStats {
    pub total_granted: u64,
    pub total_completed: u64,
    pub total_cancelled: u64,
    pub total_yield_timeouts: u64,
    pub total_direction_switches: u64,
    pub total_safety_clamps: u64,
}

impl LadderChannelStats {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.total_granted.to_le_bytes());
        hasher.update(&self.total_completed.to_le_bytes());
        hasher.update(&self.total_cancelled.to_le_bytes());
        hasher.update(&self.total_yield_timeouts.to_le_bytes());
        hasher.update(&self.total_direction_switches.to_le_bytes());
        hasher.update(&self.total_safety_clamps.to_le_bytes());
    }
}

/// Complete read-only snapshot of a single ladder channel's state, queues, and statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LadderChannelSnapshot {
    pub channel_id: LadderChannelId,
    pub config: LadderChannelConfig,
    pub active_direction: Option<LadderClimbDirection>,
    pub pending_direction_switch: Option<LadderClimbDirection>,
    pub consecutive_grants_in_direction: u32,
    pub active_climbers: Vec<LadderClimberSnapshot>,
    pub up_queue: Vec<LadderQueuedAgentSnapshot>,
    pub down_queue: Vec<LadderQueuedAgentSnapshot>,
    pub stats: LadderChannelStats,
}

/// Global status of an agent tracked by the arbiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderAgentStatus {
    Climbing {
        channel_id: LadderChannelId,
        direction: LadderClimbDirection,
        height_mm: i64,
    },
    Queued {
        channel_id: LadderChannelId,
        direction: LadderClimbDirection,
        queue_position: u32,
    },
}

/// Aggregate statistics across all channels registered in the arbiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LadderArbiterStats {
    pub channel_count: usize,
    pub active_climber_count: usize,
    pub queued_agent_count: usize,
    pub total_granted: u64,
    pub total_completed: u64,
    pub total_direction_switches: u64,
    pub total_yield_timeouts: u64,
    pub current_time_ms: u64,
}

/// Events emitted during `advance_time_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LadderArbiterTickReport {
    pub promoted: Vec<(LadderChannelId, NavAgentId, LadderClimbDirection)>,
    pub direction_switches: Vec<(LadderChannelId, LadderClimbDirection)>,
    pub timed_out_yields: Vec<(LadderChannelId, NavAgentId, LadderYieldReason)>,
}

/// Errors returned by [`NavLadderClimbSlotArbiter`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LadderClimbError {
    DuplicateChannel(LadderChannelId),
    ChannelNotFound(LadderChannelId),
    InvalidTotalHeightMm(i64),
    InvalidMinSafetySpacingMm(i64),
    ZeroSingleDirectionCapacity,
    InvalidBidirectionalCapacity(u32),
    ZeroYieldTimeoutMs,
    ZeroMaxQueueLen,
    AgentAlreadyRegistered(NavAgentId),
    AgentNotFound {
        channel_id: LadderChannelId,
        agent_id: NavAgentId,
    },
    AgentNotClimbing {
        channel_id: LadderChannelId,
        agent_id: NavAgentId,
    },
    InvalidHeightRegression {
        current_height_mm: i64,
        proposed_height_mm: i64,
        direction: LadderClimbDirection,
    },
}

impl fmt::Display for LadderClimbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateChannel(id) => write!(f, "duplicate ladder channel {}", id.0),
            Self::ChannelNotFound(id) => write!(f, "ladder channel {} not found", id.0),
            Self::InvalidTotalHeightMm(h) => {
                write!(f, "invalid ladder total_height_mm: {h} (must be > 0)")
            }
            Self::InvalidMinSafetySpacingMm(s) => {
                write!(
                    f,
                    "invalid ladder min_safety_spacing_mm: {s} (must be > 0 and <= total_height_mm)"
                )
            }
            Self::ZeroSingleDirectionCapacity => {
                write!(f, "single_direction_capacity must be > 0")
            }
            Self::InvalidBidirectionalCapacity(cap) => {
                write!(
                    f,
                    "invalid bidirectional_capacity: {cap} (must be 0 for unidirectional or >= 2)"
                )
            }
            Self::ZeroYieldTimeoutMs => write!(f, "yield_timeout_ms must be > 0"),
            Self::ZeroMaxQueueLen => write!(f, "max_queue_len must be > 0"),
            Self::AgentAlreadyRegistered(agent) => {
                write!(
                    f,
                    "agent {} is already climbing or queued on a ladder",
                    agent.0
                )
            }
            Self::AgentNotFound {
                channel_id,
                agent_id,
            } => write!(
                f,
                "agent {} not found on ladder channel {}",
                agent_id.0, channel_id.0
            ),
            Self::AgentNotClimbing {
                channel_id,
                agent_id,
            } => write!(
                f,
                "agent {} is not actively climbing ladder channel {}",
                agent_id.0, channel_id.0
            ),
            Self::InvalidHeightRegression {
                current_height_mm,
                proposed_height_mm,
                direction,
            } => write!(
                f,
                "invalid height regression for {direction:?}: current {current_height_mm}mm -> proposed {proposed_height_mm}mm"
            ),
        }
    }
}

impl std::error::Error for LadderClimbError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveClimber {
    agent_id: NavAgentId,
    direction: LadderClimbDirection,
    priority: u32,
    height_mm: i64,
    entered_time_ms: u64,
    last_progress_time_ms: u64,
}

impl ActiveClimber {
    fn to_snapshot(self) -> LadderClimberSnapshot {
        LadderClimberSnapshot {
            agent_id: self.agent_id,
            direction: self.direction,
            priority: self.priority,
            height_mm: self.height_mm,
            entered_time_ms: self.entered_time_ms,
            last_progress_time_ms: self.last_progress_time_ms,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.priority.to_le_bytes());
        hasher.update(&self.height_mm.to_le_bytes());
        hasher.update(&self.entered_time_ms.to_le_bytes());
        hasher.update(&self.last_progress_time_ms.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedEntry {
    agent_id: NavAgentId,
    direction: LadderClimbDirection,
    priority: u32,
    enqueued_time_ms: u64,
    enqueue_seq: u64,
}

impl QueuedEntry {
    fn cmp_priority(&self, other: &Self) -> Ordering {
        Reverse(self.priority)
            .cmp(&Reverse(other.priority))
            .then_with(|| self.enqueue_seq.cmp(&other.enqueue_seq))
            .then_with(|| self.agent_id.cmp(&other.agent_id))
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.priority.to_le_bytes());
        hasher.update(&self.enqueued_time_ms.to_le_bytes());
        hasher.update(&self.enqueue_seq.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LadderChannelState {
    config: LadderChannelConfig,
    active_direction: Option<LadderClimbDirection>,
    pending_direction_switch: Option<LadderClimbDirection>,
    consecutive_grants_in_direction: u32,
    active_climbers: BTreeMap<NavAgentId, ActiveClimber>,
    up_queue: VecDeque<QueuedEntry>,
    down_queue: VecDeque<QueuedEntry>,
    stats: LadderChannelStats,
}

impl LadderChannelState {
    fn new(config: LadderChannelConfig) -> Self {
        Self {
            config,
            active_direction: None,
            pending_direction_switch: None,
            consecutive_grants_in_direction: 0,
            active_climbers: BTreeMap::new(),
            up_queue: VecDeque::new(),
            down_queue: VecDeque::new(),
            stats: LadderChannelStats::default(),
        }
    }

    fn queue_for(&self, direction: LadderClimbDirection) -> &VecDeque<QueuedEntry> {
        match direction {
            LadderClimbDirection::Up => &self.up_queue,
            LadderClimbDirection::Down => &self.down_queue,
        }
    }

    fn queue_for_mut(&mut self, direction: LadderClimbDirection) -> &mut VecDeque<QueuedEntry> {
        match direction {
            LadderClimbDirection::Up => &mut self.up_queue,
            LadderClimbDirection::Down => &mut self.down_queue,
        }
    }

    fn total_queued(&self) -> usize {
        self.up_queue.len().saturating_add(self.down_queue.len())
    }

    fn active_count_in(&self, direction: LadderClimbDirection) -> u32 {
        let mut count: u32 = 0;
        for climber in self.active_climbers.values() {
            if climber.direction == direction {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn initial_height_mm(&self, direction: LadderClimbDirection) -> i64 {
        match direction {
            LadderClimbDirection::Up => 0,
            LadderClimbDirection::Down => self.config.total_height_mm,
        }
    }

    fn has_entrance_safety_clearance(&self, direction: LadderClimbDirection) -> bool {
        let spacing = self.config.min_safety_spacing_mm;
        match direction {
            LadderClimbDirection::Up => self
                .active_climbers
                .values()
                .filter(|c| c.direction == LadderClimbDirection::Up)
                .all(|c| c.height_mm >= spacing),
            LadderClimbDirection::Down => {
                let max_allowed = self.config.total_height_mm.saturating_sub(spacing);
                self.active_climbers
                    .values()
                    .filter(|c| c.direction == LadderClimbDirection::Down)
                    .all(|c| c.height_mm <= max_allowed)
            }
        }
    }

    fn oldest_wait_ms(&self, direction: LadderClimbDirection, current_time_ms: u64) -> Option<u64> {
        self.queue_for(direction)
            .iter()
            .map(|entry| current_time_ms.saturating_sub(entry.enqueued_time_ms))
            .max()
    }

    fn is_direction_starved(
        &self,
        waiting_dir: LadderClimbDirection,
        current_time_ms: u64,
    ) -> bool {
        if self.queue_for(waiting_dir).is_empty() {
            return false;
        }
        if let Some(wait_ms) = self.oldest_wait_ms(waiting_dir, current_time_ms)
            && wait_ms >= self.config.yield_timeout_ms
        {
            return true;
        }
        !self.config.is_bidirectional()
            && self.config.max_consecutive_same_dir_grants > 0
            && self.active_direction == Some(waiting_dir.opposite())
            && self.consecutive_grants_in_direction >= self.config.max_consecutive_same_dir_grants
    }

    fn update_pending_switch(&mut self, current_time_ms: u64) {
        if self.config.is_bidirectional() {
            self.pending_direction_switch = None;
            return;
        }
        let Some(active_dir) = self.active_direction else {
            self.pending_direction_switch = None;
            return;
        };
        let opposite = active_dir.opposite();
        if self.queue_for(opposite).is_empty() {
            self.pending_direction_switch = None;
            return;
        }
        if self.is_direction_starved(opposite, current_time_ms) {
            self.pending_direction_switch = Some(opposite);
        }
    }

    fn can_admit_direction(&self, direction: LadderClimbDirection, current_time_ms: u64) -> bool {
        let dir_active = self.active_count_in(direction);
        if dir_active >= self.config.single_direction_capacity {
            return false;
        }
        if !self.has_entrance_safety_clearance(direction) {
            return false;
        }

        if self.config.is_bidirectional() {
            let total_active = u32::try_from(self.active_climbers.len()).unwrap_or(u32::MAX);
            if total_active >= self.config.bidirectional_capacity {
                return false;
            }
            // Bidirectional starvation protection: if the opposite direction has waited >= timeout
            // and currently has 0 active climbers while only 1 total slot remains, reserve it for opposite.
            let opposite = direction.opposite();
            let remaining_total = self
                .config
                .bidirectional_capacity
                .saturating_sub(total_active);
            !(remaining_total == 1
                && self.active_count_in(opposite) == 0
                && self.is_direction_starved(opposite, current_time_ms))
        } else {
            // Strictly unidirectional mode.
            if let Some(pending) = self.pending_direction_switch {
                if pending != direction {
                    return false;
                }
                // Waiting for old direction to drain before entering pending direction.
                if !self.active_climbers.is_empty() {
                    return false;
                }
            }
            match self.active_direction {
                None => true,
                Some(active_dir) if active_dir == direction => {
                    // Check if opposite direction is starved before granting another same-dir slot.
                    !self.is_direction_starved(direction.opposite(), current_time_ms)
                }
                Some(_) => self.active_climbers.is_empty(),
            }
        }
    }

    fn insert_queued_sorted(&mut self, entry: QueuedEntry) -> u32 {
        let queue = self.queue_for_mut(entry.direction);
        let mut insert_idx = queue.len();
        for (idx, existing) in queue.iter().enumerate() {
            if entry.cmp_priority(existing) == Ordering::Less {
                insert_idx = idx;
                break;
            }
        }
        queue.insert(insert_idx, entry);
        u32::try_from(insert_idx).unwrap_or(u32::MAX)
    }

    fn choose_next_direction_when_empty(
        &self,
        current_time_ms: u64,
    ) -> Option<LadderClimbDirection> {
        if let Some(pending) = self.pending_direction_switch
            && !self.queue_for(pending).is_empty()
        {
            return Some(pending);
        }
        let up_front = self.up_queue.front();
        let down_front = self.down_queue.front();
        match (up_front, down_front) {
            (None, None) => None,
            (Some(_), None) => Some(LadderClimbDirection::Up),
            (None, Some(_)) => Some(LadderClimbDirection::Down),
            (Some(up), Some(down)) => {
                let up_starved =
                    self.is_direction_starved(LadderClimbDirection::Up, current_time_ms);
                let down_starved =
                    self.is_direction_starved(LadderClimbDirection::Down, current_time_ms);
                match (up_starved, down_starved) {
                    (true, false) => Some(LadderClimbDirection::Up),
                    (false, true) => Some(LadderClimbDirection::Down),
                    _ => {
                        let up_wait = self
                            .oldest_wait_ms(LadderClimbDirection::Up, current_time_ms)
                            .unwrap_or(0);
                        let down_wait = self
                            .oldest_wait_ms(LadderClimbDirection::Down, current_time_ms)
                            .unwrap_or(0);
                        match up_wait.cmp(&down_wait) {
                            Ordering::Greater => Some(LadderClimbDirection::Up),
                            Ordering::Less => Some(LadderClimbDirection::Down),
                            Ordering::Equal => match up.cmp_priority(down) {
                                Ordering::Less | Ordering::Equal => Some(LadderClimbDirection::Up),
                                Ordering::Greater => Some(LadderClimbDirection::Down),
                            },
                        }
                    }
                }
            }
        }
    }

    fn admit_climber(
        &mut self,
        agent_id: NavAgentId,
        direction: LadderClimbDirection,
        priority: u32,
        current_time_ms: u64,
    ) -> i64 {
        let initial_height_mm = self.initial_height_mm(direction);
        if !self.config.is_bidirectional() {
            if self.active_direction != Some(direction) {
                self.active_direction = Some(direction);
                self.consecutive_grants_in_direction = 0;
            }
            self.pending_direction_switch = None;
            self.consecutive_grants_in_direction =
                self.consecutive_grants_in_direction.saturating_add(1);
        }
        self.active_climbers.insert(
            agent_id,
            ActiveClimber {
                agent_id,
                direction,
                priority,
                height_mm: initial_height_mm,
                entered_time_ms: current_time_ms,
                last_progress_time_ms: current_time_ms,
            },
        );
        self.stats.total_granted = self.stats.total_granted.saturating_add(1);
        self.update_pending_switch(current_time_ms);
        initial_height_mm
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        self.config.update_hash(hasher);
        hasher.update(&[self.active_direction.map_or(0, LadderClimbDirection::tag)]);
        hasher.update(&[self
            .pending_direction_switch
            .map_or(0, LadderClimbDirection::tag)]);
        hasher.update(&self.consecutive_grants_in_direction.to_le_bytes());
        hasher.update(&(self.active_climbers.len() as u64).to_le_bytes());
        for climber in self.active_climbers.values() {
            climber.update_hash(hasher);
        }
        hasher.update(&(self.up_queue.len() as u64).to_le_bytes());
        for entry in &self.up_queue {
            entry.update_hash(hasher);
        }
        hasher.update(&(self.down_queue.len() as u64).to_le_bytes());
        for entry in &self.down_queue {
            entry.update_hash(hasher);
        }
        self.stats.update_hash(hasher);
    }
}

#[derive(Debug, Clone)]
struct NavLadderClimbSlotArbiterPieSnapshot {
    current_time_ms: u64,
    next_enqueue_seq: u64,
    channels: BTreeMap<LadderChannelId, LadderChannelState>,
    agent_channels: BTreeMap<NavAgentId, LadderChannelId>,
}

/// Deterministic vertical ladder climbing slot & congestion-yield arbiter.
///
/// Uses exclusively integer units (millimeters and milliseconds) and ordered collections
/// (`BTreeMap` and `VecDeque`) to guarantee bit-exact cross-platform replay determinism.
#[derive(Debug, Clone, Default)]
pub struct NavLadderClimbSlotArbiter {
    current_time_ms: u64,
    next_enqueue_seq: u64,
    channels: BTreeMap<LadderChannelId, LadderChannelState>,
    agent_channels: BTreeMap<NavAgentId, LadderChannelId>,
    pie_snapshot: Option<Box<NavLadderClimbSlotArbiterPieSnapshot>>,
}

impl NavLadderClimbSlotArbiter {
    /// Creates an empty arbiter at timestamp `0 ms`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the arbiter's current deterministic simulation timestamp in milliseconds.
    #[must_use]
    pub const fn current_time_ms(&self) -> u64 {
        self.current_time_ms
    }

    /// Returns the number of currently registered ladder channels.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Registers a new ladder channel after validating its configuration.
    pub fn register_channel(
        &mut self,
        channel_id: LadderChannelId,
        config: LadderChannelConfig,
    ) -> Result<(), LadderClimbError> {
        config.validate()?;
        if self.channels.contains_key(&channel_id) {
            return Err(LadderClimbError::DuplicateChannel(channel_id));
        }
        self.channels
            .insert(channel_id, LadderChannelState::new(config));
        Ok(())
    }

    /// Unregisters an existing ladder channel, clearing all active and queued agents on it.
    pub fn unregister_channel(
        &mut self,
        channel_id: LadderChannelId,
    ) -> Result<LadderChannelStats, LadderClimbError> {
        let removed = self
            .channels
            .remove(&channel_id)
            .ok_or(LadderClimbError::ChannelNotFound(channel_id))?;
        for agent_id in removed.active_climbers.keys() {
            self.agent_channels.remove(agent_id);
        }
        for entry in &removed.up_queue {
            self.agent_channels.remove(&entry.agent_id);
        }
        for entry in &removed.down_queue {
            self.agent_channels.remove(&entry.agent_id);
        }
        Ok(removed.stats)
    }

    /// Requests a climbing slot on `channel_id` for `request.agent_id`.
    pub fn request_slot(
        &mut self,
        channel_id: LadderChannelId,
        request: LadderSlotRequest,
    ) -> Result<LadderSlotDecision, LadderClimbError> {
        if self.agent_channels.contains_key(&request.agent_id) {
            return Err(LadderClimbError::AgentAlreadyRegistered(request.agent_id));
        }
        let current_time_ms = self.current_time_ms;
        let channel = self
            .channels
            .get_mut(&channel_id)
            .ok_or(LadderClimbError::ChannelNotFound(channel_id))?;

        channel.update_pending_switch(current_time_ms);

        // If the same-direction queue is empty and the channel can admit immediately, grant now.
        if channel.queue_for(request.direction).is_empty()
            && channel.can_admit_direction(request.direction, current_time_ms)
        {
            let initial_height_mm = channel.admit_climber(
                request.agent_id,
                request.direction,
                request.priority,
                current_time_ms,
            );
            self.agent_channels.insert(request.agent_id, channel_id);
            return Ok(LadderSlotDecision::Granted {
                channel_id,
                direction: request.direction,
                initial_height_mm,
            });
        }

        // Otherwise enqueue if queue capacity permits.
        let max_q = usize::try_from(channel.config.max_queue_len).unwrap_or(usize::MAX);
        if channel.total_queued() >= max_q {
            return Ok(LadderSlotDecision::Yielded {
                channel_id,
                reason: LadderYieldReason::QueueFull,
            });
        }

        let enqueue_seq = self.next_enqueue_seq;
        self.next_enqueue_seq = self.next_enqueue_seq.saturating_add(1);

        let queue_position = channel.insert_queued_sorted(QueuedEntry {
            agent_id: request.agent_id,
            direction: request.direction,
            priority: request.priority,
            enqueued_time_ms: current_time_ms,
            enqueue_seq,
        });
        channel.update_pending_switch(current_time_ms);
        self.agent_channels.insert(request.agent_id, channel_id);

        Ok(LadderSlotDecision::Queued {
            channel_id,
            direction: request.direction,
            queue_position,
        })
    }

    /// Steps an active climber's vertical height in millimeters, enforcing direction monotonicity
    /// and same-direction minimum safety spacing.
    pub fn update_climber_height(
        &mut self,
        channel_id: LadderChannelId,
        agent_id: NavAgentId,
        proposed_height_mm: i64,
    ) -> Result<LadderProgressOutcome, LadderClimbError> {
        let current_time_ms = self.current_time_ms;
        let channel = self
            .channels
            .get_mut(&channel_id)
            .ok_or(LadderClimbError::ChannelNotFound(channel_id))?;

        let current_climber =
            *channel
                .active_climbers
                .get(&agent_id)
                .ok_or(LadderClimbError::AgentNotClimbing {
                    channel_id,
                    agent_id,
                })?;

        match current_climber.direction {
            LadderClimbDirection::Up => {
                if proposed_height_mm < current_climber.height_mm {
                    return Err(LadderClimbError::InvalidHeightRegression {
                        current_height_mm: current_climber.height_mm,
                        proposed_height_mm,
                        direction: LadderClimbDirection::Up,
                    });
                }
            }
            LadderClimbDirection::Down => {
                if proposed_height_mm > current_climber.height_mm {
                    return Err(LadderClimbError::InvalidHeightRegression {
                        current_height_mm: current_climber.height_mm,
                        proposed_height_mm,
                        direction: LadderClimbDirection::Down,
                    });
                }
            }
        }

        let spacing = channel.config.min_safety_spacing_mm;
        let total_height_mm = channel.config.total_height_mm;

        // Check nearest same-direction climber strictly ahead of this climber.
        let mut blocking: Option<(i64, NavAgentId)> = None;
        for other in channel.active_climbers.values() {
            if other.agent_id == agent_id || other.direction != current_climber.direction {
                continue;
            }
            match current_climber.direction {
                LadderClimbDirection::Up => {
                    if other.height_mm >= current_climber.height_mm {
                        let max_allowed = other.height_mm.saturating_sub(spacing);
                        if proposed_height_mm > max_allowed {
                            let clamped = max_allowed.max(current_climber.height_mm);
                            let replace = match blocking {
                                None => true,
                                Some((best_h, best_id)) => {
                                    clamped < best_h
                                        || (clamped == best_h && other.agent_id < best_id)
                                }
                            };
                            if replace {
                                blocking = Some((clamped, other.agent_id));
                            }
                        }
                    }
                }
                LadderClimbDirection::Down => {
                    if other.height_mm <= current_climber.height_mm {
                        let min_allowed = other.height_mm.saturating_add(spacing);
                        if proposed_height_mm < min_allowed {
                            let clamped = min_allowed.min(current_climber.height_mm);
                            let replace = match blocking {
                                None => true,
                                Some((best_h, best_id)) => {
                                    clamped > best_h
                                        || (clamped == best_h && other.agent_id < best_id)
                                }
                            };
                            if replace {
                                blocking = Some((clamped, other.agent_id));
                            }
                        }
                    }
                }
            }
        }

        if let Some((applied_height_mm, blocking_agent_id)) = blocking {
            if let Some(climber_mut) = channel.active_climbers.get_mut(&agent_id)
                && applied_height_mm != climber_mut.height_mm
            {
                climber_mut.height_mm = applied_height_mm;
                climber_mut.last_progress_time_ms = current_time_ms;
            }
            channel.stats.total_safety_clamps = channel.stats.total_safety_clamps.saturating_add(1);
            return Ok(LadderProgressOutcome::ClampedBySafetySpacing {
                applied_height_mm,
                blocking_agent_id,
            });
        }

        // Check completion at exit boundary.
        let completed_exit = match current_climber.direction {
            LadderClimbDirection::Up if proposed_height_mm >= total_height_mm => {
                Some(total_height_mm)
            }
            LadderClimbDirection::Down if proposed_height_mm <= 0 => Some(0),
            _ => None,
        };

        if let Some(exit_height_mm) = completed_exit {
            channel.active_climbers.remove(&agent_id);
            channel.stats.total_completed = channel.stats.total_completed.saturating_add(1);
            self.agent_channels.remove(&agent_id);
            return Ok(LadderProgressOutcome::Completed { exit_height_mm });
        }

        if let Some(climber_mut) = channel.active_climbers.get_mut(&agent_id)
            && proposed_height_mm != climber_mut.height_mm
        {
            climber_mut.height_mm = proposed_height_mm;
            climber_mut.last_progress_time_ms = current_time_ms;
        }

        Ok(LadderProgressOutcome::Advanced {
            height_mm: proposed_height_mm,
        })
    }

    /// Releases an active climber or cancels a queued agent on `channel_id`.
    ///
    /// Returns `Ok(true)` if the agent was actively climbing, or `Ok(false)` if it was queued.
    pub fn release_slot(
        &mut self,
        channel_id: LadderChannelId,
        agent_id: NavAgentId,
    ) -> Result<bool, LadderClimbError> {
        let channel = self
            .channels
            .get_mut(&channel_id)
            .ok_or(LadderClimbError::ChannelNotFound(channel_id))?;

        if channel.active_climbers.remove(&agent_id).is_some() {
            channel.stats.total_cancelled = channel.stats.total_cancelled.saturating_add(1);
            self.agent_channels.remove(&agent_id);
            return Ok(true);
        }

        if let Some(idx) = channel.up_queue.iter().position(|e| e.agent_id == agent_id) {
            channel.up_queue.remove(idx);
            channel.stats.total_cancelled = channel.stats.total_cancelled.saturating_add(1);
            self.agent_channels.remove(&agent_id);
            return Ok(false);
        }

        if let Some(idx) = channel
            .down_queue
            .iter()
            .position(|e| e.agent_id == agent_id)
        {
            channel.down_queue.remove(idx);
            channel.stats.total_cancelled = channel.stats.total_cancelled.saturating_add(1);
            self.agent_channels.remove(&agent_id);
            return Ok(false);
        }

        Err(LadderClimbError::AgentNotFound {
            channel_id,
            agent_id,
        })
    }

    /// Advances the arbiter clock by `delta_ms` milliseconds, evicting stalled climbers when
    /// waiters are blocked, executing starvation-protection direction switches, and promoting
    /// eligible queued agents.
    pub fn advance_time_ms(&mut self, delta_ms: u64) -> LadderArbiterTickReport {
        self.current_time_ms = self.current_time_ms.saturating_add(delta_ms);
        let current_time_ms = self.current_time_ms;
        let mut report = LadderArbiterTickReport::default();

        let channel_ids: Vec<LadderChannelId> = self.channels.keys().copied().collect();
        for channel_id in channel_ids {
            let Some(channel) = self.channels.get_mut(&channel_id) else {
                continue;
            };

            // 1. Evict stalled climbers if any agent is waiting, preventing permanent deadlock.
            if channel.total_queued() > 0 {
                let stalled_ids: Vec<NavAgentId> = channel
                    .active_climbers
                    .values()
                    .filter(|c| {
                        current_time_ms.saturating_sub(c.last_progress_time_ms)
                            >= channel.config.yield_timeout_ms
                    })
                    .map(|c| c.agent_id)
                    .collect();
                for agent_id in stalled_ids {
                    channel.active_climbers.remove(&agent_id);
                    self.agent_channels.remove(&agent_id);
                    channel.stats.total_yield_timeouts =
                        channel.stats.total_yield_timeouts.saturating_add(1);
                    report.timed_out_yields.push((
                        channel_id,
                        agent_id,
                        LadderYieldReason::StalledTimeout,
                    ));
                }
            }

            // 2. Refresh starvation-protection switch state.
            channel.update_pending_switch(current_time_ms);

            // 3. Promote waiting agents deterministically.
            if channel.config.is_bidirectional() {
                Self::promote_bidirectional(channel_id, channel, current_time_ms, &mut report);
            } else {
                Self::promote_unidirectional(channel_id, channel, current_time_ms, &mut report);
            }
        }

        report
    }

    fn promote_unidirectional(
        channel_id: LadderChannelId,
        channel: &mut LadderChannelState,
        current_time_ms: u64,
        report: &mut LadderArbiterTickReport,
    ) {
        if channel.active_climbers.is_empty() {
            let next_dir = channel.choose_next_direction_when_empty(current_time_ms);
            if let Some(dir) = next_dir {
                if let Some(prev_dir) = channel.active_direction
                    && prev_dir != dir
                {
                    channel.stats.total_direction_switches =
                        channel.stats.total_direction_switches.saturating_add(1);
                    report.direction_switches.push((channel_id, dir));
                }
                channel.active_direction = Some(dir);
                channel.pending_direction_switch = None;
                channel.consecutive_grants_in_direction = 0;
            } else {
                channel.active_direction = None;
                channel.pending_direction_switch = None;
                channel.consecutive_grants_in_direction = 0;
                return;
            }
        }

        let Some(active_dir) = channel.active_direction else {
            return;
        };

        while !channel.queue_for(active_dir).is_empty()
            && channel.can_admit_direction(active_dir, current_time_ms)
        {
            let Some(entry) = channel.queue_for_mut(active_dir).pop_front() else {
                break;
            };
            let _ = channel.admit_climber(
                entry.agent_id,
                entry.direction,
                entry.priority,
                current_time_ms,
            );
            report
                .promoted
                .push((channel_id, entry.agent_id, entry.direction));
        }
    }

    fn promote_bidirectional(
        channel_id: LadderChannelId,
        channel: &mut LadderChannelState,
        current_time_ms: u64,
        report: &mut LadderArbiterTickReport,
    ) {
        loop {
            let up_eligible = !channel.up_queue.is_empty()
                && channel.can_admit_direction(LadderClimbDirection::Up, current_time_ms);
            let down_eligible = !channel.down_queue.is_empty()
                && channel.can_admit_direction(LadderClimbDirection::Down, current_time_ms);

            let chosen_dir = match (up_eligible, down_eligible) {
                (false, false) => break,
                (true, false) => LadderClimbDirection::Up,
                (false, true) => LadderClimbDirection::Down,
                (true, true) => {
                    let up_starved =
                        channel.is_direction_starved(LadderClimbDirection::Up, current_time_ms);
                    let down_starved =
                        channel.is_direction_starved(LadderClimbDirection::Down, current_time_ms);
                    match (up_starved, down_starved) {
                        (true, false) => LadderClimbDirection::Up,
                        (false, true) => LadderClimbDirection::Down,
                        _ => match (channel.up_queue.front(), channel.down_queue.front()) {
                            (Some(up), Some(down)) => match up.cmp_priority(down) {
                                Ordering::Less | Ordering::Equal => LadderClimbDirection::Up,
                                Ordering::Greater => LadderClimbDirection::Down,
                            },
                            (Some(_), None) => LadderClimbDirection::Up,
                            (None, Some(_)) => LadderClimbDirection::Down,
                            (None, None) => break,
                        },
                    }
                }
            };

            let Some(entry) = channel.queue_for_mut(chosen_dir).pop_front() else {
                break;
            };
            let _ = channel.admit_climber(
                entry.agent_id,
                entry.direction,
                entry.priority,
                current_time_ms,
            );
            report
                .promoted
                .push((channel_id, entry.agent_id, entry.direction));
        }
    }

    /// Returns a complete read-only snapshot of `channel_id`.
    pub fn channel_snapshot(
        &self,
        channel_id: LadderChannelId,
    ) -> Result<LadderChannelSnapshot, LadderClimbError> {
        let channel = self
            .channels
            .get(&channel_id)
            .ok_or(LadderClimbError::ChannelNotFound(channel_id))?;

        let active_climbers = channel
            .active_climbers
            .values()
            .copied()
            .map(ActiveClimber::to_snapshot)
            .collect();

        let up_queue = channel
            .up_queue
            .iter()
            .enumerate()
            .map(|(idx, e)| LadderQueuedAgentSnapshot {
                agent_id: e.agent_id,
                direction: e.direction,
                priority: e.priority,
                enqueued_time_ms: e.enqueued_time_ms,
                enqueue_seq: e.enqueue_seq,
                queue_position: u32::try_from(idx).unwrap_or(u32::MAX),
            })
            .collect();

        let down_queue = channel
            .down_queue
            .iter()
            .enumerate()
            .map(|(idx, e)| LadderQueuedAgentSnapshot {
                agent_id: e.agent_id,
                direction: e.direction,
                priority: e.priority,
                enqueued_time_ms: e.enqueued_time_ms,
                enqueue_seq: e.enqueue_seq,
                queue_position: u32::try_from(idx).unwrap_or(u32::MAX),
            })
            .collect();

        Ok(LadderChannelSnapshot {
            channel_id,
            config: channel.config,
            active_direction: channel.active_direction,
            pending_direction_switch: channel.pending_direction_switch,
            consecutive_grants_in_direction: channel.consecutive_grants_in_direction,
            active_climbers,
            up_queue,
            down_queue,
            stats: channel.stats,
        })
    }

    /// Queries the current climbing or queued status of `agent_id`, if registered.
    #[must_use]
    pub fn agent_status(&self, agent_id: NavAgentId) -> Option<LadderAgentStatus> {
        let &channel_id = self.agent_channels.get(&agent_id)?;
        let channel = self.channels.get(&channel_id)?;

        if let Some(climber) = channel.active_climbers.get(&agent_id) {
            return Some(LadderAgentStatus::Climbing {
                channel_id,
                direction: climber.direction,
                height_mm: climber.height_mm,
            });
        }
        if let Some(idx) = channel.up_queue.iter().position(|e| e.agent_id == agent_id) {
            return Some(LadderAgentStatus::Queued {
                channel_id,
                direction: LadderClimbDirection::Up,
                queue_position: u32::try_from(idx).unwrap_or(u32::MAX),
            });
        }
        if let Some(idx) = channel
            .down_queue
            .iter()
            .position(|e| e.agent_id == agent_id)
        {
            return Some(LadderAgentStatus::Queued {
                channel_id,
                direction: LadderClimbDirection::Down,
                queue_position: u32::try_from(idx).unwrap_or(u32::MAX),
            });
        }
        None
    }

    /// Returns aggregate statistics across all registered ladder channels.
    #[must_use]
    pub fn arbiter_stats(&self) -> LadderArbiterStats {
        let mut stats = LadderArbiterStats {
            channel_count: self.channels.len(),
            current_time_ms: self.current_time_ms,
            ..LadderArbiterStats::default()
        };
        for channel in self.channels.values() {
            stats.active_climber_count = stats
                .active_climber_count
                .saturating_add(channel.active_climbers.len());
            stats.queued_agent_count = stats
                .queued_agent_count
                .saturating_add(channel.total_queued());
            stats.total_granted = stats
                .total_granted
                .saturating_add(channel.stats.total_granted);
            stats.total_completed = stats
                .total_completed
                .saturating_add(channel.stats.total_completed);
            stats.total_direction_switches = stats
                .total_direction_switches
                .saturating_add(channel.stats.total_direction_switches);
            stats.total_yield_timeouts = stats
                .total_yield_timeouts
                .saturating_add(channel.stats.total_yield_timeouts);
        }
        stats
    }

    /// Computes a domain-separated BLAKE3 hash of the entire deterministic arbiter state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.current_time_ms.to_le_bytes());
        hasher.update(&self.next_enqueue_seq.to_le_bytes());
        hasher.update(&(self.channels.len() as u64).to_le_bytes());
        for (channel_id, channel) in &self.channels {
            hasher.update(&channel_id.0.to_le_bytes());
            channel.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }

    /// Computes the lowercase 64-character hexadecimal representation of [`Self::state_hash`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        blake3::Hash::from_bytes(self.state_hash())
            .to_hex()
            .to_string()
    }

    /// Resets all runtime state to a clean zero-residue baseline for PIE transitions.
    pub fn reset_for_pie(&mut self) {
        self.current_time_ms = 0;
        self.next_enqueue_seq = 0;
        self.channels.clear();
        self.agent_channels.clear();
    }
}

impl PieParticipant for NavLadderClimbSlotArbiter {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_ladder_climb_slot_arbiter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavLadderClimbSlotArbiterPieSnapshot {
            current_time_ms: self.current_time_ms,
            next_enqueue_seq: self.next_enqueue_seq,
            channels: self.channels.clone(),
            agent_channels: self.agent_channels.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_time_ms = snapshot.current_time_ms;
            self.next_enqueue_seq = snapshot.next_enqueue_seq;
            self.channels = snapshot.channels;
            self.agent_channels = snapshot.agent_channels;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(agent_id: u64, direction: LadderClimbDirection, priority: u32) -> LadderSlotRequest {
        LadderSlotRequest {
            agent_id: NavAgentId(agent_id),
            direction,
            priority,
        }
    }

    #[test]
    fn config_validation_rejects_invalid_parameters() {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let ch = LadderChannelId(1);

        let cfg = LadderChannelConfig {
            total_height_mm: 0,
            ..LadderChannelConfig::default()
        };
        assert_eq!(
            arbiter.register_channel(ch, cfg),
            Err(LadderClimbError::InvalidTotalHeightMm(0))
        );

        let default_cfg = LadderChannelConfig::default();
        let cfg = LadderChannelConfig {
            min_safety_spacing_mm: default_cfg.total_height_mm + 1,
            ..default_cfg
        };
        assert_eq!(
            arbiter.register_channel(ch, cfg),
            Err(LadderClimbError::InvalidMinSafetySpacingMm(
                default_cfg.total_height_mm + 1
            ))
        );

        let cfg = LadderChannelConfig {
            single_direction_capacity: 0,
            ..LadderChannelConfig::default()
        };
        assert_eq!(
            arbiter.register_channel(ch, cfg),
            Err(LadderClimbError::ZeroSingleDirectionCapacity)
        );

        let cfg = LadderChannelConfig {
            bidirectional_capacity: 1,
            ..LadderChannelConfig::default()
        };
        assert_eq!(
            arbiter.register_channel(ch, cfg),
            Err(LadderClimbError::InvalidBidirectionalCapacity(1))
        );

        let cfg = LadderChannelConfig {
            yield_timeout_ms: 0,
            ..LadderChannelConfig::default()
        };
        assert_eq!(
            arbiter.register_channel(ch, cfg),
            Err(LadderClimbError::ZeroYieldTimeoutMs)
        );

        let cfg = LadderChannelConfig {
            max_queue_len: 0,
            ..LadderChannelConfig::default()
        };
        assert_eq!(
            arbiter.register_channel(ch, cfg),
            Err(LadderClimbError::ZeroMaxQueueLen)
        );

        assert_eq!(arbiter.channel_count(), 0);
    }

    #[test]
    fn unidirectional_slot_grant_safety_spacing_and_completion() {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let ch = LadderChannelId(10);
        arbiter
            .register_channel(ch, LadderChannelConfig::default())
            .expect("valid channel");

        // Agent 1 enters climbing Up at 0 mm.
        assert_eq!(
            arbiter.request_slot(ch, req(1, LadderClimbDirection::Up, 10)),
            Ok(LadderSlotDecision::Granted {
                channel_id: ch,
                direction: LadderClimbDirection::Up,
                initial_height_mm: 0,
            })
        );

        // Agent 2 cannot enter yet because Agent 1 is at 0 mm (< 1500 mm min_safety_spacing_mm).
        assert_eq!(
            arbiter.request_slot(ch, req(2, LadderClimbDirection::Up, 10)),
            Ok(LadderSlotDecision::Queued {
                channel_id: ch,
                direction: LadderClimbDirection::Up,
                queue_position: 0,
            })
        );

        // Agent 1 advances to 2000 mm; advancing time promotes Agent 2.
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(1), 2_000),
            Ok(LadderProgressOutcome::Advanced { height_mm: 2_000 })
        );
        let tick = arbiter.advance_time_ms(100);
        assert_eq!(
            tick.promoted,
            vec![(ch, NavAgentId(2), LadderClimbDirection::Up)]
        );

        // Agent 2 tries to jump to 1000 mm, but Agent 1 is at 2000 mm -> clamped to 500 mm.
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(2), 1_000),
            Ok(LadderProgressOutcome::ClampedBySafetySpacing {
                applied_height_mm: 500,
                blocking_agent_id: NavAgentId(1),
            })
        );

        // Height regression is rejected.
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(2), 400),
            Err(LadderClimbError::InvalidHeightRegression {
                current_height_mm: 500,
                proposed_height_mm: 400,
                direction: LadderClimbDirection::Up,
            })
        );

        // Agent 1 finishes at 6000 mm.
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(1), 6_000),
            Ok(LadderProgressOutcome::Completed {
                exit_height_mm: 6_000
            })
        );
        assert_eq!(arbiter.agent_status(NavAgentId(1)), None);
        assert_eq!(arbiter.arbiter_stats().total_completed, 1);
    }

    #[test]
    fn bidirectional_concurrent_climbing_and_capacity_limits() {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let ch = LadderChannelId(20);
        let cfg = LadderChannelConfig {
            total_height_mm: 5_000,
            min_safety_spacing_mm: 1_000,
            single_direction_capacity: 2,
            bidirectional_capacity: 3,
            yield_timeout_ms: 2_000,
            max_queue_len: 4,
            max_consecutive_same_dir_grants: 0,
        };
        arbiter.register_channel(ch, cfg).expect("valid config");

        // Agent 1 climbs Up and Agent 2 climbs Down concurrently.
        assert_eq!(
            arbiter.request_slot(ch, req(1, LadderClimbDirection::Up, 5)),
            Ok(LadderSlotDecision::Granted {
                channel_id: ch,
                direction: LadderClimbDirection::Up,
                initial_height_mm: 0,
            })
        );
        assert_eq!(
            arbiter.request_slot(ch, req(2, LadderClimbDirection::Down, 5)),
            Ok(LadderSlotDecision::Granted {
                channel_id: ch,
                direction: LadderClimbDirection::Down,
                initial_height_mm: 5_000,
            })
        );

        // Advance Agent 1 past safety spacing, then admit Agent 3 climbing Up (3/3 total).
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(1), 1_500),
            Ok(LadderProgressOutcome::Advanced { height_mm: 1_500 })
        );
        assert_eq!(
            arbiter.request_slot(ch, req(3, LadderClimbDirection::Up, 5)),
            Ok(LadderSlotDecision::Granted {
                channel_id: ch,
                direction: LadderClimbDirection::Up,
                initial_height_mm: 0,
            })
        );

        // Channel is now at bidirectional_capacity (3), so Agent 4 climbing Down queues.
        assert_eq!(
            arbiter.request_slot(ch, req(4, LadderClimbDirection::Down, 10)),
            Ok(LadderSlotDecision::Queued {
                channel_id: ch,
                direction: LadderClimbDirection::Down,
                queue_position: 0,
            })
        );
    }

    #[test]
    fn starvation_protection_switches_direction_after_timeout() {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let ch = LadderChannelId(30);
        let cfg = LadderChannelConfig {
            total_height_mm: 4_000,
            min_safety_spacing_mm: 1_000,
            single_direction_capacity: 2,
            bidirectional_capacity: 0,
            yield_timeout_ms: 1_000,
            max_queue_len: 6,
            max_consecutive_same_dir_grants: 5,
        };
        arbiter.register_channel(ch, cfg).expect("valid config");

        // Agent 1 climbs Up and moves to 1500 mm.
        assert!(matches!(
            arbiter.request_slot(ch, req(1, LadderClimbDirection::Up, 10)),
            Ok(LadderSlotDecision::Granted { .. })
        ));
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(1), 1_500),
            Ok(LadderProgressOutcome::Advanced { height_mm: 1_500 })
        );

        // Agent 2 requests Down -> queued.
        assert!(matches!(
            arbiter.request_slot(ch, req(2, LadderClimbDirection::Down, 10)),
            Ok(LadderSlotDecision::Queued { .. })
        ));

        // Advance 500 ms and keep Agent 1 moving so it does not stall.
        let _ = arbiter.advance_time_ms(500);
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(1), 2_500),
            Ok(LadderProgressOutcome::Advanced { height_mm: 2_500 })
        );
        // Advance another 600 ms -> Agent 2 waited 1100 ms >= 1000 ms timeout -> draining mode!
        let _ = arbiter.advance_time_ms(600);
        let snap = arbiter.channel_snapshot(ch).expect("snapshot");
        assert_eq!(
            snap.pending_direction_switch,
            Some(LadderClimbDirection::Down)
        );

        // New Up Agent 3 must NOT cut in front of starved Down Agent 2.
        assert!(matches!(
            arbiter.request_slot(ch, req(3, LadderClimbDirection::Up, 99)),
            Ok(LadderSlotDecision::Queued { .. })
        ));

        // Once Agent 1 completes, advancing time flips direction to Down and promotes Agent 2.
        assert_eq!(
            arbiter.update_climber_height(ch, NavAgentId(1), 4_000),
            Ok(LadderProgressOutcome::Completed {
                exit_height_mm: 4_000
            })
        );
        let tick = arbiter.advance_time_ms(50);
        assert_eq!(
            tick.direction_switches,
            vec![(ch, LadderClimbDirection::Down)]
        );
        assert_eq!(
            tick.promoted,
            vec![(ch, NavAgentId(2), LadderClimbDirection::Down)]
        );
    }

    #[test]
    fn stalled_climber_eviction_prevents_opposite_deadlock() {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let ch = LadderChannelId(40);
        let cfg = LadderChannelConfig {
            total_height_mm: 3_000,
            min_safety_spacing_mm: 1_000,
            single_direction_capacity: 1,
            bidirectional_capacity: 0,
            yield_timeout_ms: 1_000,
            max_queue_len: 4,
            max_consecutive_same_dir_grants: 2,
        };
        arbiter.register_channel(ch, cfg).expect("valid config");

        assert!(matches!(
            arbiter.request_slot(ch, req(1, LadderClimbDirection::Up, 10)),
            Ok(LadderSlotDecision::Granted { .. })
        ));
        assert!(matches!(
            arbiter.request_slot(ch, req(2, LadderClimbDirection::Down, 10)),
            Ok(LadderSlotDecision::Queued { .. })
        ));

        // Agent 1 makes no progress for 1000 ms -> evicted, direction switches to Down, Agent 2 promoted.
        let tick = arbiter.advance_time_ms(1_000);
        assert_eq!(
            tick.timed_out_yields,
            vec![(ch, NavAgentId(1), LadderYieldReason::StalledTimeout)]
        );
        assert_eq!(
            tick.direction_switches,
            vec![(ch, LadderClimbDirection::Down)]
        );
        assert_eq!(
            tick.promoted,
            vec![(ch, NavAgentId(2), LadderClimbDirection::Down)]
        );
        assert_eq!(arbiter.agent_status(NavAgentId(1)), None);
        assert_eq!(arbiter.arbiter_stats().total_yield_timeouts, 1);
    }

    #[test]
    fn priority_ordering_release_and_unregister_cleanup() {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let ch = LadderChannelId(50);
        let cfg = LadderChannelConfig {
            single_direction_capacity: 1,
            max_queue_len: 2,
            ..LadderChannelConfig::default()
        };
        arbiter.register_channel(ch, cfg).expect("valid config");

        assert!(matches!(
            arbiter.request_slot(ch, req(1, LadderClimbDirection::Up, 5)),
            Ok(LadderSlotDecision::Granted { .. })
        ));
        // Duplicate agent rejected.
        assert_eq!(
            arbiter.request_slot(ch, req(1, LadderClimbDirection::Up, 5)),
            Err(LadderClimbError::AgentAlreadyRegistered(NavAgentId(1)))
        );

        // Queue Agent 2 (priority 10) then Agent 3 (priority 50) -> Agent 3 placed at position 0.
        assert_eq!(
            arbiter.request_slot(ch, req(2, LadderClimbDirection::Up, 10)),
            Ok(LadderSlotDecision::Queued {
                channel_id: ch,
                direction: LadderClimbDirection::Up,
                queue_position: 0,
            })
        );
        assert_eq!(
            arbiter.request_slot(ch, req(3, LadderClimbDirection::Up, 50)),
            Ok(LadderSlotDecision::Queued {
                channel_id: ch,
                direction: LadderClimbDirection::Up,
                queue_position: 0,
            })
        );
        // Queue is now full (2/2).
        assert_eq!(
            arbiter.request_slot(ch, req(4, LadderClimbDirection::Up, 99)),
            Ok(LadderSlotDecision::Yielded {
                channel_id: ch,
                reason: LadderYieldReason::QueueFull,
            })
        );

        // Cancel queued Agent 2.
        assert_eq!(arbiter.release_slot(ch, NavAgentId(2)), Ok(false));
        assert_eq!(arbiter.agent_status(NavAgentId(2)), None);

        // Unregister channel cleans up remaining agents (1 and 3).
        let stats = arbiter.unregister_channel(ch).expect("unregister");
        assert_eq!(stats.total_granted, 1);
        assert_eq!(stats.total_cancelled, 1);
        assert_eq!(arbiter.agent_status(NavAgentId(1)), None);
        assert_eq!(arbiter.agent_status(NavAgentId(3)), None);
    }

    #[test]
    fn pie_snapshot_roundtrip_zero_residue_reset_and_hash_hex() {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let baseline_hash = arbiter.state_hash();
        let baseline_hex = arbiter.state_hash_hex();
        assert_eq!(baseline_hex.len(), 64);

        let ch = LadderChannelId(99);
        arbiter
            .register_channel(ch, LadderChannelConfig::default())
            .expect("register");
        assert!(matches!(
            arbiter.request_slot(ch, req(1, LadderClimbDirection::Up, 20)),
            Ok(LadderSlotDecision::Granted { .. })
        ));
        let pre_pie_hash = arbiter.state_hash();
        assert_ne!(pre_pie_hash, baseline_hash);

        arbiter.capture_pie_snapshot();
        // Capturing snapshot must not alter deterministic state hash.
        assert_eq!(PieParticipant::state_hash(&arbiter), pre_pie_hash);

        // Mutate during PIE.
        let _ = arbiter.request_slot(ch, req(2, LadderClimbDirection::Down, 30));
        let _ = arbiter.advance_time_ms(500);
        assert_ne!(arbiter.state_hash(), pre_pie_hash);

        // Restore snapshot -> exact pre-PIE hash.
        arbiter.restore_pie_snapshot();
        assert_eq!(arbiter.state_hash(), pre_pie_hash);

        // Reset PIE state -> zero-residue baseline hash.
        arbiter.reset_pie_state();
        assert_eq!(arbiter.state_hash(), baseline_hash);
        assert_eq!(arbiter.state_hash_hex(), baseline_hex);
    }
}
