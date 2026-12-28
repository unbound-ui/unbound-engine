use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for BLAKE3 state hashing of [`RpcRateLimiter`].
pub const RPC_RATE_LIMITER_HASH_DOMAIN: &[u8] = b"unbound.net.rpc_rate_limiter.v1";

/// Fixed-point token scale (`1_000` milli-tokens = `1` whole token).
pub const RPC_MILLI_TOKEN_SCALE: u64 = 1_000;

/// Default token bucket capacity in milli-tokens (`10` whole tokens).
pub const DEFAULT_RPC_BUCKET_CAPACITY_MILLI_TOKENS: u64 = 10_000;

/// Default per-tick token refill rate in milli-tokens (`1` whole token per tick).
pub const DEFAULT_RPC_REFILL_MILLI_TOKENS_PER_TICK: u64 = 1_000;

/// Default baseline cost per RPC call in milli-tokens (`1` whole token).
pub const DEFAULT_RPC_BASE_COST_MILLI_TOKENS: u64 = 1_000;

/// Default consecutive rate-limit violations required to trip the flood circuit breaker.
pub const DEFAULT_RPC_VIOLATION_THRESHOLD: u32 = 5;

/// Default quarantine cooldown duration in simulation ticks.
pub const DEFAULT_RPC_QUARANTINE_COOLDOWN_TICKS: u64 = 60;

/// Deterministic identifier for a remote network peer invoking RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RpcPeerId(pub u64);

impl RpcPeerId {
    /// Creates a new [`RpcPeerId`] from a raw `u64` value.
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

impl From<u64> for RpcPeerId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for RpcPeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer#{}", self.0)
    }
}

/// Deterministic identifier for an RPC channel with an independent quota policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RpcChannelId(pub u32);

impl RpcChannelId {
    /// Creates a new [`RpcChannelId`] from a raw `u32` value.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u32` identifier.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl From<u32> for RpcChannelId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl fmt::Display for RpcChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rpc_ch#{}", self.0)
    }
}

/// Validation and runtime errors produced by [`RpcBucketPolicy`] and [`RpcRateLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcRateLimiterError {
    /// Bucket capacity was configured as zero milli-tokens.
    ZeroCapacity,
    /// Baseline per-call RPC cost was configured as zero milli-tokens.
    ZeroBaseCost,
    /// Consecutive violation threshold was configured as zero.
    ZeroViolationThreshold,
    /// Quarantine cooldown duration was configured as zero ticks.
    ZeroQuarantineCooldown,
    /// Baseline per-call cost exceeded the bucket's maximum burst capacity.
    BaseCostExceedsCapacity {
        /// Configured baseline cost in milli-tokens.
        base_cost_milli_tokens: u64,
        /// Configured bucket capacity in milli-tokens.
        capacity_milli_tokens: u64,
    },
    /// Channel has no registered policy and no default fallback policy is configured.
    UnregisteredChannel {
        /// Channel identifier that lacked a policy.
        channel_id: RpcChannelId,
    },
    /// Supplied simulation tick moved backwards relative to the last processed tick.
    TickRegression {
        /// Previously processed simulation tick.
        previous_tick: u64,
        /// Regressed simulation tick supplied by the caller.
        provided_tick: u64,
    },
    /// Explicit per-request RPC cost was zero milli-tokens.
    ZeroRequestCost,
}

impl fmt::Display for RpcRateLimiterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCapacity => {
                write!(f, "rpc bucket capacity_milli_tokens must be greater than 0")
            }
            Self::ZeroBaseCost => {
                write!(
                    f,
                    "rpc bucket base_cost_milli_tokens must be greater than 0"
                )
            }
            Self::ZeroViolationThreshold => {
                write!(f, "rpc bucket violation_threshold must be greater than 0")
            }
            Self::ZeroQuarantineCooldown => {
                write!(
                    f,
                    "rpc bucket quarantine_cooldown_ticks must be greater than 0"
                )
            }
            Self::BaseCostExceedsCapacity {
                base_cost_milli_tokens,
                capacity_milli_tokens,
            } => write!(
                f,
                "rpc bucket base_cost_milli_tokens ({base_cost_milli_tokens}) exceeds capacity_milli_tokens ({capacity_milli_tokens})"
            ),
            Self::UnregisteredChannel { channel_id } => {
                write!(f, "no rpc rate-limit policy registered for {channel_id}")
            }
            Self::TickRegression {
                previous_tick,
                provided_tick,
            } => write!(
                f,
                "simulation tick regressed from {previous_tick} to {provided_tick}"
            ),
            Self::ZeroRequestCost => {
                write!(f, "rpc request cost_milli_tokens must be greater than 0")
            }
        }
    }
}

impl Error for RpcRateLimiterError {}

/// Deterministic integer token-bucket and flood-quarantine policy for an RPC channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcBucketPolicy {
    /// Maximum token balance (burst capacity) in milli-tokens (`1_000` = `1` token).
    pub capacity_milli_tokens: u64,
    /// Milli-tokens replenished per simulation tick (`0` means finite burst-only quota).
    pub refill_milli_tokens_per_tick: u64,
    /// Baseline token cost per RPC invocation in milli-tokens.
    pub base_cost_milli_tokens: u64,
    /// Consecutive rate-limit violations required before isolating the peer in quarantine.
    pub violation_threshold: u32,
    /// Number of simulation ticks a quarantined peer remains isolated before automatic recovery.
    pub quarantine_cooldown_ticks: u64,
}

impl Default for RpcBucketPolicy {
    fn default() -> Self {
        Self {
            capacity_milli_tokens: DEFAULT_RPC_BUCKET_CAPACITY_MILLI_TOKENS,
            refill_milli_tokens_per_tick: DEFAULT_RPC_REFILL_MILLI_TOKENS_PER_TICK,
            base_cost_milli_tokens: DEFAULT_RPC_BASE_COST_MILLI_TOKENS,
            violation_threshold: DEFAULT_RPC_VIOLATION_THRESHOLD,
            quarantine_cooldown_ticks: DEFAULT_RPC_QUARANTINE_COOLDOWN_TICKS,
        }
    }
}

impl RpcBucketPolicy {
    /// Validates policy invariants strictly without mutating the policy.
    ///
    /// Note: `refill_milli_tokens_per_tick == 0` is permitted to express finite burst-only quotas.
    pub const fn validate(&self) -> Result<(), RpcRateLimiterError> {
        if self.capacity_milli_tokens == 0 {
            return Err(RpcRateLimiterError::ZeroCapacity);
        }
        if self.base_cost_milli_tokens == 0 {
            return Err(RpcRateLimiterError::ZeroBaseCost);
        }
        if self.base_cost_milli_tokens > self.capacity_milli_tokens {
            return Err(RpcRateLimiterError::BaseCostExceedsCapacity {
                base_cost_milli_tokens: self.base_cost_milli_tokens,
                capacity_milli_tokens: self.capacity_milli_tokens,
            });
        }
        if self.violation_threshold == 0 {
            return Err(RpcRateLimiterError::ZeroViolationThreshold);
        }
        if self.quarantine_cooldown_ticks == 0 {
            return Err(RpcRateLimiterError::ZeroQuarantineCooldown);
        }
        Ok(())
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.capacity_milli_tokens);
        hasher.write_u64(self.refill_milli_tokens_per_tick);
        hasher.write_u64(self.base_cost_milli_tokens);
        hasher.write_u32(self.violation_threshold);
        hasher.write_u64(self.quarantine_cooldown_ticks);
    }
}

/// Deterministic admission verdict returned by [`RpcRateLimiter::check_rpc`] and
/// [`RpcRateLimiter::check_rpc_with_cost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcDecision {
    /// RPC call was admitted and its token cost was deducted from the peer's channel bucket.
    Allowed {
        /// Remaining milli-token balance after deduction.
        remaining_milli_tokens: u64,
    },
    /// RPC call was rejected because the peer's channel bucket lacked sufficient milli-tokens.
    RateLimited {
        /// Remaining milli-token balance in the bucket.
        remaining_milli_tokens: u64,
        /// Additional milli-tokens needed to satisfy the rejected call.
        deficit_milli_tokens: u64,
        /// Current consecutive violation count on this `(peer, channel)` bucket.
        consecutive_violations: u32,
        /// Minimum ticks until enough tokens refill, or `None` if refill cannot satisfy the cost.
        retry_after_ticks: Option<u64>,
    },
    /// Peer is isolated by the malicious-flood circuit breaker until `quarantine_until_tick`.
    Quarantined {
        /// Simulation tick at which quarantine automatically expires.
        quarantine_until_tick: u64,
        /// Remaining ticks until deterministic recovery (`quarantine_until_tick - current_tick`).
        remaining_cooldown_ticks: u64,
        /// Consecutive violations that tripped or sustained the circuit breaker.
        consecutive_violations: u32,
    },
}

impl RpcDecision {
    /// Returns `true` when the decision is [`RpcDecision::Allowed`].
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    /// Returns `true` when the decision is [`RpcDecision::RateLimited`].
    #[must_use]
    pub const fn is_rate_limited(self) -> bool {
        matches!(self, Self::RateLimited { .. })
    }

    /// Returns `true` when the decision is [`RpcDecision::Quarantined`].
    #[must_use]
    pub const fn is_quarantined(self) -> bool {
        matches!(self, Self::Quarantined { .. })
    }
}

/// Read-only deterministic snapshot of a peer's quota and quarantine status on a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerQuotaSnapshot {
    /// Target peer identifier.
    pub peer_id: RpcPeerId,
    /// Target RPC channel identifier.
    pub channel_id: RpcChannelId,
    /// Projected available milli-tokens at the queried simulation tick.
    pub available_milli_tokens: u64,
    /// Effective bucket capacity in milli-tokens.
    pub capacity_milli_tokens: u64,
    /// Effective per-tick refill rate in milli-tokens.
    pub refill_milli_tokens_per_tick: u64,
    /// Last simulation tick when this bucket was refilled, or `None` if untouched.
    pub last_refill_tick: Option<u64>,
    /// Current consecutive violation count on this `(peer, channel)` bucket.
    pub consecutive_violations: u32,
    /// Whether the peer is currently quarantined at the queried simulation tick.
    pub is_quarantined: bool,
    /// Quarantine expiration tick if currently quarantined.
    pub quarantine_until_tick: Option<u64>,
    /// Total RPC calls admitted on this `(peer, channel)` bucket.
    pub total_allowed: u64,
    /// Total RPC calls rate-limited on this `(peer, channel)` bucket.
    pub total_rate_limited: u64,
    /// Total RPC calls rejected due to quarantine on this `(peer, channel)` bucket.
    pub total_quarantined_rejections: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BucketState {
    available_milli_tokens: u64,
    last_refill_tick: u64,
    consecutive_violations: u32,
    total_allowed: u64,
    total_rate_limited: u64,
    total_quarantined_rejections: u64,
}

impl BucketState {
    const fn initial(capacity_milli_tokens: u64, current_tick: u64) -> Self {
        Self {
            available_milli_tokens: capacity_milli_tokens,
            last_refill_tick: current_tick,
            consecutive_violations: 0,
            total_allowed: 0,
            total_rate_limited: 0,
            total_quarantined_rejections: 0,
        }
    }

    fn refill_to(&mut self, current_tick: u64, policy: RpcBucketPolicy) {
        let elapsed_ticks = current_tick.saturating_sub(self.last_refill_tick);
        let gained = elapsed_ticks.saturating_mul(policy.refill_milli_tokens_per_tick);
        self.available_milli_tokens = self
            .available_milli_tokens
            .saturating_add(gained)
            .min(policy.capacity_milli_tokens);
        self.last_refill_tick = current_tick;
    }

    fn projected_tokens(&self, current_tick: u64, policy: RpcBucketPolicy) -> u64 {
        let elapsed_ticks = current_tick.saturating_sub(self.last_refill_tick);
        let gained = elapsed_ticks.saturating_mul(policy.refill_milli_tokens_per_tick);
        self.available_milli_tokens
            .saturating_add(gained)
            .min(policy.capacity_milli_tokens)
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.available_milli_tokens);
        hasher.write_u64(self.last_refill_tick);
        hasher.write_u32(self.consecutive_violations);
        hasher.write_u64(self.total_allowed);
        hasher.write_u64(self.total_rate_limited);
        hasher.write_u64(self.total_quarantined_rejections);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QuarantineState {
    quarantine_until_tick: u64,
    consecutive_violations: u32,
    trigger_channel: RpcChannelId,
    total_trips: u64,
    total_quarantined_rejections: u64,
}

impl QuarantineState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.quarantine_until_tick);
        hasher.write_u32(self.consecutive_violations);
        hasher.write_u32(self.trigger_channel.0);
        hasher.write_u64(self.total_trips);
        hasher.write_u64(self.total_quarantined_rejections);
    }
}

#[derive(Debug, Clone, Default)]
struct RateLimiterRuntimeState {
    buckets: BTreeMap<(RpcPeerId, RpcChannelId), BucketState>,
    quarantines: BTreeMap<RpcPeerId, QuarantineState>,
    last_tick: Option<u64>,
    backward_tick_count: u64,
}

impl RateLimiterRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.buckets.len() as u64);
        for (&(peer_id, channel_id), bucket) in &self.buckets {
            hasher.write_u64(peer_id.0);
            hasher.write_u32(channel_id.0);
            bucket.write_blake3(hasher);
        }

        hasher.write_u64(self.quarantines.len() as u64);
        for (&peer_id, quarantine) in &self.quarantines {
            hasher.write_u64(peer_id.0);
            quarantine.write_blake3(hasher);
        }

        write_opt_u64(hasher, self.last_tick);
        hasher.write_u64(self.backward_tick_count);
    }
}

#[derive(Debug, Clone)]
struct RpcRateLimiterPieSnapshot {
    default_policy: Option<RpcBucketPolicy>,
    channel_policies: BTreeMap<RpcChannelId, RpcBucketPolicy>,
    runtime: RateLimiterRuntimeState,
}

/// Deterministic per-peer, per-channel RPC token-bucket rate limiter and malicious-flood circuit breaker.
///
/// Uses integer milli-token accounting, logical simulation ticks (zero wall clock, zero floating-point,
/// zero hash randomization), [`BTreeMap`] state storage, and saturating arithmetic throughout.
#[derive(Debug, Clone)]
pub struct RpcRateLimiter {
    default_policy: Option<RpcBucketPolicy>,
    channel_policies: BTreeMap<RpcChannelId, RpcBucketPolicy>,
    runtime: RateLimiterRuntimeState,
    pie_snapshot: Option<Box<RpcRateLimiterPieSnapshot>>,
}

impl Default for RpcRateLimiter {
    fn default() -> Self {
        Self::new(RpcBucketPolicy::default())
    }
}

impl RpcRateLimiter {
    /// Creates a new [`RpcRateLimiter`] using `default_policy` as the fallback policy for
    /// unregistered channels.
    ///
    /// Panic-free even if `default_policy` has boundary values such as zero capacity or zero refill.
    #[must_use]
    pub fn new(default_policy: RpcBucketPolicy) -> Self {
        Self {
            default_policy: Some(default_policy),
            channel_policies: BTreeMap::new(),
            runtime: RateLimiterRuntimeState::default(),
            pie_snapshot: None,
        }
    }

    /// Creates a new [`RpcRateLimiter`] only after strictly validating `default_policy`.
    pub fn try_new(default_policy: RpcBucketPolicy) -> Result<Self, RpcRateLimiterError> {
        default_policy.validate()?;
        Ok(Self::new(default_policy))
    }

    /// Creates a new [`RpcRateLimiter`] with no fallback policy; calls on unregistered channels
    /// return [`RpcRateLimiterError::UnregisteredChannel`].
    #[must_use]
    pub fn with_strict_channels() -> Self {
        Self {
            default_policy: None,
            channel_policies: BTreeMap::new(),
            runtime: RateLimiterRuntimeState::default(),
            pie_snapshot: None,
        }
    }

    /// Registers or replaces a validated [`RpcBucketPolicy`] for `channel_id`.
    pub fn register_channel_policy(
        &mut self,
        channel_id: RpcChannelId,
        policy: RpcBucketPolicy,
    ) -> Result<(), RpcRateLimiterError> {
        policy.validate()?;
        self.channel_policies.insert(channel_id, policy);
        Ok(())
    }

    /// Removes a channel-specific policy, reverting future lookups on `channel_id` to the default
    /// fallback policy (if configured).
    pub fn remove_channel_policy(&mut self, channel_id: RpcChannelId) -> Option<RpcBucketPolicy> {
        self.channel_policies.remove(&channel_id)
    }

    /// Returns the configured default fallback policy, if any.
    #[must_use]
    pub const fn default_policy(&self) -> Option<RpcBucketPolicy> {
        self.default_policy
    }

    /// Resolves the effective [`RpcBucketPolicy`] for `channel_id`, falling back to
    /// [`Self::default_policy`] when `channel_id` is not explicitly registered.
    #[must_use]
    pub fn policy_for_channel(&self, channel_id: RpcChannelId) -> Option<RpcBucketPolicy> {
        self.channel_policies
            .get(&channel_id)
            .copied()
            .or(self.default_policy)
    }

    /// Evaluates a standard RPC invocation on `(peer_id, channel_id)` at `current_tick` using the
    /// channel policy's `base_cost_milli_tokens`.
    pub fn check_rpc(
        &mut self,
        peer_id: RpcPeerId,
        channel_id: RpcChannelId,
        current_tick: u64,
    ) -> Result<RpcDecision, RpcRateLimiterError> {
        let policy = self
            .policy_for_channel(channel_id)
            .ok_or(RpcRateLimiterError::UnregisteredChannel { channel_id })?;
        self.check_rpc_inner(
            peer_id,
            channel_id,
            current_tick,
            policy,
            policy.base_cost_milli_tokens,
        )
    }

    /// Evaluates an RPC invocation on `(peer_id, channel_id)` at `current_tick` with an explicit
    /// milli-token cost.
    pub fn check_rpc_with_cost(
        &mut self,
        peer_id: RpcPeerId,
        channel_id: RpcChannelId,
        current_tick: u64,
        cost_milli_tokens: u64,
    ) -> Result<RpcDecision, RpcRateLimiterError> {
        if cost_milli_tokens == 0 {
            return Err(RpcRateLimiterError::ZeroRequestCost);
        }
        let policy = self
            .policy_for_channel(channel_id)
            .ok_or(RpcRateLimiterError::UnregisteredChannel { channel_id })?;
        self.check_rpc_inner(peer_id, channel_id, current_tick, policy, cost_milli_tokens)
    }

    /// Returns `true` if `peer_id` is actively quarantined at `current_tick`.
    #[must_use]
    pub fn is_peer_quarantined(&self, peer_id: RpcPeerId, current_tick: u64) -> bool {
        self.runtime
            .quarantines
            .get(&peer_id)
            .is_some_and(|q| current_tick < q.quarantine_until_tick)
    }

    /// Returns the quarantine expiration tick for `peer_id`, if currently tracked as quarantined.
    #[must_use]
    pub fn quarantine_until_tick(&self, peer_id: RpcPeerId) -> Option<u64> {
        self.runtime
            .quarantines
            .get(&peer_id)
            .map(|q| q.quarantine_until_tick)
    }

    /// Manually lifts an active quarantine for `peer_id` and resets its consecutive violation counters.
    ///
    /// Returns `true` if `peer_id` had an active quarantine entry.
    pub fn release_quarantine(&mut self, peer_id: RpcPeerId) -> bool {
        let removed = self.runtime.quarantines.remove(&peer_id).is_some();
        if removed {
            for (&(bucket_peer, _), bucket) in &mut self.runtime.buckets {
                if bucket_peer == peer_id {
                    bucket.consecutive_violations = 0;
                }
            }
        }
        removed
    }

    /// Returns a read-only quota and quarantine snapshot for `(peer_id, channel_id)` projected at
    /// `current_tick`, or `None` if `channel_id` has no effective policy.
    #[must_use]
    pub fn peer_quota_snapshot(
        &self,
        peer_id: RpcPeerId,
        channel_id: RpcChannelId,
        current_tick: u64,
    ) -> Option<PeerQuotaSnapshot> {
        let policy = self.policy_for_channel(channel_id)?;
        let bucket = self.runtime.buckets.get(&(peer_id, channel_id));
        let quarantine = self.runtime.quarantines.get(&peer_id);
        let is_quarantined = quarantine.is_some_and(|q| current_tick < q.quarantine_until_tick);
        let quarantine_until_tick = if is_quarantined {
            quarantine.map(|q| q.quarantine_until_tick)
        } else {
            None
        };

        let (
            available_milli_tokens,
            last_refill_tick,
            consecutive_violations,
            total_allowed,
            total_rate_limited,
            total_quarantined_rejections,
        ) = if let Some(state) = bucket {
            let effective_violations = if quarantine.is_some() && !is_quarantined {
                0
            } else {
                state.consecutive_violations
            };
            (
                state.projected_tokens(current_tick, policy),
                Some(state.last_refill_tick),
                effective_violations,
                state.total_allowed,
                state.total_rate_limited,
                state.total_quarantined_rejections,
            )
        } else {
            (policy.capacity_milli_tokens, None, 0, 0, 0, 0)
        };

        Some(PeerQuotaSnapshot {
            peer_id,
            channel_id,
            available_milli_tokens,
            capacity_milli_tokens: policy.capacity_milli_tokens,
            refill_milli_tokens_per_tick: policy.refill_milli_tokens_per_tick,
            last_refill_tick,
            consecutive_violations,
            is_quarantined,
            quarantine_until_tick,
            total_allowed,
            total_rate_limited,
            total_quarantined_rejections,
        })
    }

    /// Returns the number of tracked `(RpcPeerId, RpcChannelId)` token buckets.
    #[must_use]
    pub fn tracked_bucket_count(&self) -> usize {
        self.runtime.buckets.len()
    }

    /// Returns the number of peers actively quarantined at `current_tick`.
    #[must_use]
    pub fn quarantined_peer_count(&self, current_tick: u64) -> usize {
        self.runtime
            .quarantines
            .values()
            .filter(|q| current_tick < q.quarantine_until_tick)
            .count()
    }

    /// Returns the number of regressed simulation ticks observed and rejected.
    #[must_use]
    pub const fn backward_tick_count(&self) -> u64 {
        self.runtime.backward_tick_count
    }

    /// Resets all peer token buckets, quarantine states, and tick tracking while preserving
    /// registered channel policies and the default fallback policy.
    pub fn reset(&mut self) {
        self.runtime = RateLimiterRuntimeState::default();
    }

    /// Computes a domain-separated BLAKE3 digest (`unbound.net.rpc_rate_limiter.v1`) covering all
    /// channel policies, peer token balances, violation counters, and quarantine expiration ticks.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(RPC_RATE_LIMITER_HASH_DOMAIN);

        hasher.write_bool(self.default_policy.is_some());
        if let Some(policy) = self.default_policy {
            policy.write_blake3(&mut hasher);
        }

        hasher.write_u64(self.channel_policies.len() as u64);
        for (&channel_id, policy) in &self.channel_policies {
            hasher.write_u32(channel_id.0);
            policy.write_blake3(&mut hasher);
        }

        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn check_rpc_inner(
        &mut self,
        peer_id: RpcPeerId,
        channel_id: RpcChannelId,
        current_tick: u64,
        policy: RpcBucketPolicy,
        cost_milli_tokens: u64,
    ) -> Result<RpcDecision, RpcRateLimiterError> {
        if let Some(previous_tick) = self.runtime.last_tick
            && current_tick < previous_tick
        {
            self.runtime.backward_tick_count = self.runtime.backward_tick_count.saturating_add(1);
            return Err(RpcRateLimiterError::TickRegression {
                previous_tick,
                provided_tick: current_tick,
            });
        }
        self.runtime.last_tick = Some(current_tick);

        // Step 1: Check active quarantine and deterministically expire if cooldown elapsed.
        if let Some(quarantine) = self.runtime.quarantines.get_mut(&peer_id) {
            if current_tick < quarantine.quarantine_until_tick {
                quarantine.total_quarantined_rejections =
                    quarantine.total_quarantined_rejections.saturating_add(1);
                let decision = RpcDecision::Quarantined {
                    quarantine_until_tick: quarantine.quarantine_until_tick,
                    remaining_cooldown_ticks: quarantine
                        .quarantine_until_tick
                        .saturating_sub(current_tick),
                    consecutive_violations: quarantine.consecutive_violations,
                };
                if let Some(bucket) = self.runtime.buckets.get_mut(&(peer_id, channel_id)) {
                    bucket.total_quarantined_rejections =
                        bucket.total_quarantined_rejections.saturating_add(1);
                }
                return Ok(decision);
            }

            // Cooldown expired: deterministically remove quarantine and clear violation streaks.
            self.runtime.quarantines.remove(&peer_id);
            for (&(bucket_peer, _), bucket) in &mut self.runtime.buckets {
                if bucket_peer == peer_id {
                    bucket.consecutive_violations = 0;
                }
            }
        }

        // Step 2: Refill or initialize the `(peer_id, channel_id)` token bucket.
        let bucket = self
            .runtime
            .buckets
            .entry((peer_id, channel_id))
            .or_insert_with(|| BucketState::initial(policy.capacity_milli_tokens, current_tick));
        bucket.refill_to(current_tick, policy);

        // Step 3: Admit if capacity > 0 and cost > 0 and balance covers cost; otherwise reject.
        if policy.capacity_milli_tokens > 0
            && cost_milli_tokens > 0
            && bucket.available_milli_tokens >= cost_milli_tokens
        {
            bucket.available_milli_tokens = bucket
                .available_milli_tokens
                .saturating_sub(cost_milli_tokens);
            bucket.consecutive_violations = 0;
            bucket.total_allowed = bucket.total_allowed.saturating_add(1);
            return Ok(RpcDecision::Allowed {
                remaining_milli_tokens: bucket.available_milli_tokens,
            });
        }

        // Step 4: Record violation and trip circuit breaker if threshold is reached.
        let deficit_milli_tokens = cost_milli_tokens.saturating_sub(bucket.available_milli_tokens);
        bucket.consecutive_violations = bucket.consecutive_violations.saturating_add(1);
        let consecutive_violations = bucket.consecutive_violations;

        if policy.violation_threshold > 0 && consecutive_violations >= policy.violation_threshold {
            let quarantine_until_tick =
                current_tick.saturating_add(policy.quarantine_cooldown_ticks);
            let remaining_cooldown_ticks = quarantine_until_tick.saturating_sub(current_tick);
            bucket.total_quarantined_rejections =
                bucket.total_quarantined_rejections.saturating_add(1);

            self.runtime.quarantines.insert(
                peer_id,
                QuarantineState {
                    quarantine_until_tick,
                    consecutive_violations,
                    trigger_channel: channel_id,
                    total_trips: 1,
                    total_quarantined_rejections: 1,
                },
            );

            return Ok(RpcDecision::Quarantined {
                quarantine_until_tick,
                remaining_cooldown_ticks,
                consecutive_violations,
            });
        }

        bucket.total_rate_limited = bucket.total_rate_limited.saturating_add(1);
        let retry_after_ticks = if policy.refill_milli_tokens_per_tick == 0
            || cost_milli_tokens > policy.capacity_milli_tokens
        {
            None
        } else {
            Some(deficit_milli_tokens.div_ceil(policy.refill_milli_tokens_per_tick))
        };

        Ok(RpcDecision::RateLimited {
            remaining_milli_tokens: bucket.available_milli_tokens,
            deficit_milli_tokens,
            consecutive_violations,
            retry_after_ticks,
        })
    }
}

impl PieParticipant for RpcRateLimiter {
    fn participant_name(&self) -> &'static str {
        "net_rpc_rate_limiter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(RpcRateLimiterPieSnapshot {
            default_policy: self.default_policy,
            channel_policies: self.channel_policies.clone(),
            runtime: self.runtime.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.default_policy = snapshot.default_policy;
            self.channel_policies = snapshot.channel_policies;
            self.runtime = snapshot.runtime;
        } else {
            self.reset();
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
    fn policy_validation_rejects_invalid_bounds_and_allows_zero_refill() {
        let burst_only = RpcBucketPolicy {
            capacity_milli_tokens: 3_000,
            refill_milli_tokens_per_tick: 0,
            base_cost_milli_tokens: 1_000,
            violation_threshold: 2,
            quarantine_cooldown_ticks: 10,
        };
        assert_eq!(burst_only.validate(), Ok(()));

        let zero_cap = RpcBucketPolicy {
            capacity_milli_tokens: 0,
            ..burst_only
        };
        assert_eq!(zero_cap.validate(), Err(RpcRateLimiterError::ZeroCapacity));

        let zero_cost = RpcBucketPolicy {
            base_cost_milli_tokens: 0,
            ..burst_only
        };
        assert_eq!(zero_cost.validate(), Err(RpcRateLimiterError::ZeroBaseCost));

        let oversized_base_cost = RpcBucketPolicy {
            base_cost_milli_tokens: 5_000,
            ..burst_only
        };
        assert_eq!(
            oversized_base_cost.validate(),
            Err(RpcRateLimiterError::BaseCostExceedsCapacity {
                base_cost_milli_tokens: 5_000,
                capacity_milli_tokens: 3_000,
            })
        );

        let zero_threshold = RpcBucketPolicy {
            violation_threshold: 0,
            ..burst_only
        };
        assert_eq!(
            zero_threshold.validate(),
            Err(RpcRateLimiterError::ZeroViolationThreshold)
        );

        let zero_cooldown = RpcBucketPolicy {
            quarantine_cooldown_ticks: 0,
            ..burst_only
        };
        assert_eq!(
            zero_cooldown.validate(),
            Err(RpcRateLimiterError::ZeroQuarantineCooldown)
        );
    }

    #[test]
    fn id_display_and_conversions_work_deterministically() {
        let peer = RpcPeerId::from(42);
        let channel = RpcChannelId::from(7);
        assert_eq!(peer.raw(), 42);
        assert_eq!(channel.raw(), 7);
        assert_eq!(peer.to_string(), "peer#42");
        assert_eq!(channel.to_string(), "rpc_ch#7");
    }
}
