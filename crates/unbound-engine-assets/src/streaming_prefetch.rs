use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const DEFAULT_PREFETCH_BYTES_PER_TICK: u64 = 2 * 1024 * 1024;
pub const DEFAULT_PREFETCH_BURST_CAPACITY_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_PREFETCH_MAX_CONCURRENT_INFLIGHT: usize = 8;
pub const DEFAULT_PREFETCH_AGING_INTERVAL_TICKS: u64 = 16;
pub const DEFAULT_PREFETCH_BASE_RETRY_BACKOFF_TICKS: u64 = 2;
pub const DEFAULT_PREFETCH_MAX_RETRY_BACKOFF_TICKS: u64 = 32;
pub const DEFAULT_PREFETCH_MAX_RETRIES: u32 = 3;

pub const STREAMING_PREFETCH_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:streaming-prefetch-state:v1";
pub const STREAMING_PREFETCH_PLAN_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:streaming-prefetch-plan:v1";

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum PrefetchPriorityTier {
    Speculative = 0,
    #[default]
    Normal = 1,
    Lod = 2,
    Critical = 3,
}

impl PrefetchPriorityTier {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Speculative => 0,
            Self::Normal => 1,
            Self::Lod => 2,
            Self::Critical => 3,
        }
    }

    #[must_use]
    pub const fn dispatch_rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::Lod => 1,
            Self::Normal => 2,
            Self::Speculative => 3,
        }
    }

    #[must_use]
    pub const fn escalate_one(self) -> Self {
        match self {
            Self::Speculative => Self::Normal,
            Self::Normal => Self::Lod,
            Self::Lod | Self::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrefetchPriorityKey {
    pub effective_tier_rank: u8,
    pub inverted_visibility_weight: u16,
    pub distance_quantized: u32,
    pub dependency_depth: u16,
    pub enqueued_tick: u64,
    pub asset_key: String,
}

impl PrefetchPriorityKey {
    #[must_use]
    pub fn from_parts(
        effective_tier: PrefetchPriorityTier,
        visibility_weight: u16,
        distance_quantized: u32,
        dependency_depth: u16,
        enqueued_tick: u64,
        asset_key: impl Into<String>,
    ) -> Self {
        Self {
            effective_tier_rank: effective_tier.dispatch_rank(),
            inverted_visibility_weight: u16::MAX.saturating_sub(visibility_weight),
            distance_quantized,
            dependency_depth,
            enqueued_tick,
            asset_key: asset_key.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchRequest {
    pub asset_key: String,
    pub size_bytes: u64,
    pub tier: PrefetchPriorityTier,
    pub distance_quantized: u32,
    pub visibility_weight: u16,
    pub dependency_depth: u16,
    pub enqueued_tick: u64,
}

impl PrefetchRequest {
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        size_bytes: u64,
        tier: PrefetchPriorityTier,
        distance_quantized: u32,
        visibility_weight: u16,
        dependency_depth: u16,
        enqueued_tick: u64,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            size_bytes,
            tier,
            distance_quantized,
            visibility_weight,
            dependency_depth,
            enqueued_tick,
        }
    }

    #[must_use]
    pub fn priority_key(&self) -> PrefetchPriorityKey {
        PrefetchPriorityKey::from_parts(
            self.tier,
            self.visibility_weight,
            self.distance_quantized,
            self.dependency_depth,
            self.enqueued_tick,
            self.asset_key.as_str(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchBandwidthConfig {
    pub bytes_per_tick: u64,
    pub burst_capacity_bytes: u64,
    pub max_concurrent_inflight: usize,
    pub aging_interval_ticks: u64,
    pub base_retry_backoff_ticks: u64,
    pub max_retry_backoff_ticks: u64,
    pub max_retries: u32,
}

impl Default for PrefetchBandwidthConfig {
    fn default() -> Self {
        Self {
            bytes_per_tick: DEFAULT_PREFETCH_BYTES_PER_TICK,
            burst_capacity_bytes: DEFAULT_PREFETCH_BURST_CAPACITY_BYTES,
            max_concurrent_inflight: DEFAULT_PREFETCH_MAX_CONCURRENT_INFLIGHT,
            aging_interval_ticks: DEFAULT_PREFETCH_AGING_INTERVAL_TICKS,
            base_retry_backoff_ticks: DEFAULT_PREFETCH_BASE_RETRY_BACKOFF_TICKS,
            max_retry_backoff_ticks: DEFAULT_PREFETCH_MAX_RETRY_BACKOFF_TICKS,
            max_retries: DEFAULT_PREFETCH_MAX_RETRIES,
        }
    }
}

impl PrefetchBandwidthConfig {
    #[must_use]
    pub const fn new(
        bytes_per_tick: u64,
        burst_capacity_bytes: u64,
        max_concurrent_inflight: usize,
    ) -> Self {
        Self {
            bytes_per_tick,
            burst_capacity_bytes,
            max_concurrent_inflight,
            aging_interval_ticks: DEFAULT_PREFETCH_AGING_INTERVAL_TICKS,
            base_retry_backoff_ticks: DEFAULT_PREFETCH_BASE_RETRY_BACKOFF_TICKS,
            max_retry_backoff_ticks: DEFAULT_PREFETCH_MAX_RETRY_BACKOFF_TICKS,
            max_retries: DEFAULT_PREFETCH_MAX_RETRIES,
        }
    }

    #[must_use]
    pub const fn with_aging_interval_ticks(mut self, aging_interval_ticks: u64) -> Self {
        self.aging_interval_ticks = aging_interval_ticks;
        self
    }

    #[must_use]
    pub const fn with_retry_policy(
        mut self,
        base_retry_backoff_ticks: u64,
        max_retry_backoff_ticks: u64,
        max_retries: u32,
    ) -> Self {
        self.base_retry_backoff_ticks = base_retry_backoff_ticks;
        self.max_retry_backoff_ticks = max_retry_backoff_ticks;
        self.max_retries = max_retries;
        self
    }

    pub fn validate(&self) -> Result<(), PrefetchError> {
        if self.bytes_per_tick == 0 {
            return Err(PrefetchError::InvalidConfig {
                reason: "bytes_per_tick must be greater than zero",
            });
        }
        if self.burst_capacity_bytes < self.bytes_per_tick {
            return Err(PrefetchError::InvalidConfig {
                reason: "burst_capacity_bytes must be greater than or equal to bytes_per_tick",
            });
        }
        if self.max_concurrent_inflight == 0 {
            return Err(PrefetchError::InvalidConfig {
                reason: "max_concurrent_inflight must be greater than zero",
            });
        }
        if self.max_retries > 0 && self.max_retry_backoff_ticks < self.base_retry_backoff_ticks {
            return Err(PrefetchError::InvalidConfig {
                reason: "max_retry_backoff_ticks must be greater than or equal to base_retry_backoff_ticks",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrefetchError {
    EmptyAssetKey,
    InvalidConfig {
        reason: &'static str,
    },
    RequestExceedsBurstCapacity {
        asset_key: String,
        size_bytes: u64,
        burst_capacity_bytes: u64,
    },
    AssetNotFound {
        asset_key: String,
    },
    AssetNotInflight {
        asset_key: String,
    },
    NonMonotonicTick {
        current_tick: u64,
        requested_tick: u64,
    },
}

impl fmt::Display for PrefetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAssetKey => write!(f, "prefetch asset key must not be empty"),
            Self::InvalidConfig { reason } => write!(f, "invalid prefetch config: {reason}"),
            Self::RequestExceedsBurstCapacity {
                asset_key,
                size_bytes,
                burst_capacity_bytes,
            } => write!(
                f,
                "prefetch request `{asset_key}` ({size_bytes}B) exceeds burst capacity ({burst_capacity_bytes}B)"
            ),
            Self::AssetNotFound { asset_key } => {
                write!(f, "prefetch asset not found: `{asset_key}`")
            }
            Self::AssetNotInflight { asset_key } => {
                write!(f, "prefetch asset is not inflight: `{asset_key}`")
            }
            Self::NonMonotonicTick {
                current_tick,
                requested_tick,
            } => write!(
                f,
                "prefetch tick must be monotonic: current={current_tick}, requested={requested_tick}"
            ),
        }
    }
}

impl Error for PrefetchError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrefetchEnqueueOutcome {
    Enqueued,
    Updated,
    AlreadyInflight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrefetchCancelOutcome {
    CancelledPending,
    CancelledInflight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrefetchRetryOutcome {
    ScheduledRetry {
        attempt: u32,
        backoff_ticks: u64,
        ready_tick: u64,
    },
    Exhausted {
        attempts: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrefetchDeferReason {
    InsufficientBandwidth,
    ConcurrencyLimitReached,
    RetryBackoffPending,
}

impl PrefetchDeferReason {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::InsufficientBandwidth => 0,
            Self::ConcurrencyLimitReached => 1,
            Self::RetryBackoffPending => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchPendingEntry {
    pub request: PrefetchRequest,
    pub effective_tier: PrefetchPriorityTier,
    pub last_aged_tick: u64,
    pub ready_tick: u64,
    pub retry_count: u32,
}

impl PrefetchPendingEntry {
    #[must_use]
    pub fn effective_priority_key(&self) -> PrefetchPriorityKey {
        PrefetchPriorityKey::from_parts(
            self.effective_tier,
            self.request.visibility_weight,
            self.request.distance_quantized,
            self.request.dependency_depth,
            self.request.enqueued_tick,
            self.request.asset_key.as_str(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchInflightEntry {
    pub request: PrefetchRequest,
    pub effective_tier: PrefetchPriorityTier,
    pub dispatched_tick: u64,
    pub retry_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchDispatchItem {
    pub asset_key: String,
    pub size_bytes: u64,
    pub base_tier: PrefetchPriorityTier,
    pub effective_tier: PrefetchPriorityTier,
    pub priority_key: PrefetchPriorityKey,
    pub retry_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchDeferredItem {
    pub asset_key: String,
    pub size_bytes: u64,
    pub effective_tier: PrefetchPriorityTier,
    pub reason: PrefetchDeferReason,
    pub ready_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchTickDispatchPlan {
    pub tick: u64,
    pub dispatched: Vec<PrefetchDispatchItem>,
    pub deferred: Vec<PrefetchDeferredItem>,
    pub dispatched_bytes: u64,
    pub remaining_budget_bytes: u64,
    pub inflight_count: usize,
    pub pending_count: usize,
    pub aging_promotions_this_tick: u64,
    pub plan_hash: [u8; 32],
}

impl PrefetchTickDispatchPlan {
    #[must_use]
    pub fn dispatched_keys(&self) -> Vec<&str> {
        self.dispatched
            .iter()
            .map(|item| item.asset_key.as_str())
            .collect()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchSchedulerStats {
    pub total_dispatched_bytes: u64,
    pub total_dispatched_count: u64,
    pub total_completed_count: u64,
    pub total_cancelled_count: u64,
    pub total_retries_scheduled: u64,
    pub total_failed_exhausted: u64,
    pub aging_promotions: u64,
    pub throttled_deferrals: u64,
    pub deferred_by_bandwidth: u64,
    pub deferred_by_concurrency: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchSchedulerSnapshot {
    pub config: PrefetchBandwidthConfig,
    pub logical_tick: u64,
    pub last_replenish_tick: Option<u64>,
    pub available_budget_bytes: u64,
    pub pending: BTreeMap<String, PrefetchPendingEntry>,
    pub inflight: BTreeMap<String, PrefetchInflightEntry>,
    pub stats: PrefetchSchedulerStats,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PrefetchBandwidthScheduler {
    config: PrefetchBandwidthConfig,
    logical_tick: u64,
    last_replenish_tick: Option<u64>,
    available_budget_bytes: u64,
    pending: BTreeMap<String, PrefetchPendingEntry>,
    inflight: BTreeMap<String, PrefetchInflightEntry>,
    stats: PrefetchSchedulerStats,
    pie_snapshot: Option<PrefetchSchedulerSnapshot>,
}

impl PrefetchBandwidthScheduler {
    pub fn new(config: PrefetchBandwidthConfig) -> Result<Self, PrefetchError> {
        config.validate()?;
        Ok(Self {
            config,
            logical_tick: 0,
            last_replenish_tick: None,
            available_budget_bytes: 0,
            pending: BTreeMap::new(),
            inflight: BTreeMap::new(),
            stats: PrefetchSchedulerStats::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &PrefetchBandwidthConfig {
        &self.config
    }

    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    #[must_use]
    pub const fn available_budget_bytes(&self) -> u64 {
        self.available_budget_bytes
    }

    #[must_use]
    pub fn pending(&self) -> &BTreeMap<String, PrefetchPendingEntry> {
        &self.pending
    }

    #[must_use]
    pub fn inflight(&self) -> &BTreeMap<String, PrefetchInflightEntry> {
        &self.inflight
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    #[must_use]
    pub fn stats(&self) -> &PrefetchSchedulerStats {
        &self.stats
    }

    pub fn enqueue(
        &mut self,
        request: PrefetchRequest,
    ) -> Result<PrefetchEnqueueOutcome, PrefetchError> {
        if request.asset_key.is_empty() {
            return Err(PrefetchError::EmptyAssetKey);
        }
        if request.size_bytes > self.config.burst_capacity_bytes {
            return Err(PrefetchError::RequestExceedsBurstCapacity {
                asset_key: request.asset_key,
                size_bytes: request.size_bytes,
                burst_capacity_bytes: self.config.burst_capacity_bytes,
            });
        }
        if self.inflight.contains_key(&request.asset_key) {
            return Ok(PrefetchEnqueueOutcome::AlreadyInflight);
        }
        let key = request.asset_key.clone();
        if let Some(existing) = self.pending.get_mut(&key) {
            let incoming_tier = request.tier;
            let best_tier = existing.effective_tier.max(incoming_tier);
            let earliest_enqueued = existing.request.enqueued_tick.min(request.enqueued_tick);
            let mut updated_request = request;
            updated_request.enqueued_tick = earliest_enqueued;
            existing.request = updated_request;
            existing.effective_tier = best_tier;
            return Ok(PrefetchEnqueueOutcome::Updated);
        }
        let effective_tier = request.tier;
        let last_aged_tick = request.enqueued_tick;
        let ready_tick = request.enqueued_tick;
        self.pending.insert(
            key,
            PrefetchPendingEntry {
                request,
                effective_tier,
                last_aged_tick,
                ready_tick,
                retry_count: 0,
            },
        );
        Ok(PrefetchEnqueueOutcome::Enqueued)
    }

    pub fn cancel(&mut self, asset_key: &str) -> Result<PrefetchCancelOutcome, PrefetchError> {
        if self.pending.remove(asset_key).is_some() {
            self.stats.total_cancelled_count = self.stats.total_cancelled_count.saturating_add(1);
            return Ok(PrefetchCancelOutcome::CancelledPending);
        }
        if self.inflight.remove(asset_key).is_some() {
            self.stats.total_cancelled_count = self.stats.total_cancelled_count.saturating_add(1);
            return Ok(PrefetchCancelOutcome::CancelledInflight);
        }
        Err(PrefetchError::AssetNotFound {
            asset_key: asset_key.to_owned(),
        })
    }

    pub fn complete(&mut self, asset_key: &str) -> Result<PrefetchInflightEntry, PrefetchError> {
        let Some(entry) = self.inflight.remove(asset_key) else {
            return Err(PrefetchError::AssetNotInflight {
                asset_key: asset_key.to_owned(),
            });
        };
        self.stats.total_completed_count = self.stats.total_completed_count.saturating_add(1);
        Ok(entry)
    }

    pub fn fail_and_schedule_retry(
        &mut self,
        asset_key: &str,
    ) -> Result<PrefetchRetryOutcome, PrefetchError> {
        let Some(entry) = self.inflight.remove(asset_key) else {
            return Err(PrefetchError::AssetNotInflight {
                asset_key: asset_key.to_owned(),
            });
        };
        if entry.retry_count >= self.config.max_retries {
            self.stats.total_failed_exhausted = self.stats.total_failed_exhausted.saturating_add(1);
            return Ok(PrefetchRetryOutcome::Exhausted {
                attempts: entry.retry_count,
            });
        }
        let next_attempt = entry.retry_count.saturating_add(1);
        let shift = next_attempt.saturating_sub(1).min(63);
        let multiplier = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
        let backoff_ticks = self
            .config
            .base_retry_backoff_ticks
            .saturating_mul(multiplier)
            .min(self.config.max_retry_backoff_ticks);
        let ready_tick = self.logical_tick.saturating_add(backoff_ticks);
        let key = entry.request.asset_key.clone();
        self.pending.insert(
            key,
            PrefetchPendingEntry {
                request: entry.request,
                effective_tier: entry.effective_tier,
                last_aged_tick: ready_tick,
                ready_tick,
                retry_count: next_attempt,
            },
        );
        self.stats.total_retries_scheduled = self.stats.total_retries_scheduled.saturating_add(1);
        Ok(PrefetchRetryOutcome::ScheduledRetry {
            attempt: next_attempt,
            backoff_ticks,
            ready_tick,
        })
    }

    pub fn plan_tick_dispatches(
        &mut self,
        tick: u64,
    ) -> Result<PrefetchTickDispatchPlan, PrefetchError> {
        if tick < self.logical_tick {
            return Err(PrefetchError::NonMonotonicTick {
                current_tick: self.logical_tick,
                requested_tick: tick,
            });
        }
        self.replenish_budget(tick);
        self.logical_tick = tick;

        let aging_promotions_this_tick = self.apply_aging_promotions(tick);

        let mut eligible: Vec<(PrefetchPriorityKey, String)> = Vec::new();
        let mut deferred: Vec<PrefetchDeferredItem> = Vec::new();

        for entry in self.pending.values() {
            if tick < entry.ready_tick {
                deferred.push(PrefetchDeferredItem {
                    asset_key: entry.request.asset_key.clone(),
                    size_bytes: entry.request.size_bytes,
                    effective_tier: entry.effective_tier,
                    reason: PrefetchDeferReason::RetryBackoffPending,
                    ready_tick: entry.ready_tick,
                });
            } else {
                eligible.push((
                    entry.effective_priority_key(),
                    entry.request.asset_key.clone(),
                ));
            }
        }

        eligible.sort_by(|left, right| left.0.cmp(&right.0));

        let mut dispatched: Vec<PrefetchDispatchItem> = Vec::new();
        let mut dispatched_bytes = 0_u64;

        for (priority_key, asset_key) in eligible {
            if self.inflight.len() >= self.config.max_concurrent_inflight {
                if let Some(entry) = self.pending.get(&asset_key) {
                    self.stats.throttled_deferrals =
                        self.stats.throttled_deferrals.saturating_add(1);
                    self.stats.deferred_by_concurrency =
                        self.stats.deferred_by_concurrency.saturating_add(1);
                    deferred.push(PrefetchDeferredItem {
                        asset_key: entry.request.asset_key.clone(),
                        size_bytes: entry.request.size_bytes,
                        effective_tier: entry.effective_tier,
                        reason: PrefetchDeferReason::ConcurrencyLimitReached,
                        ready_tick: entry.ready_tick,
                    });
                }
                continue;
            }

            let Some(size_bytes) = self
                .pending
                .get(&asset_key)
                .map(|entry| entry.request.size_bytes)
            else {
                continue;
            };

            if size_bytes > self.available_budget_bytes {
                if let Some(entry) = self.pending.get(&asset_key) {
                    self.stats.throttled_deferrals =
                        self.stats.throttled_deferrals.saturating_add(1);
                    self.stats.deferred_by_bandwidth =
                        self.stats.deferred_by_bandwidth.saturating_add(1);
                    deferred.push(PrefetchDeferredItem {
                        asset_key: entry.request.asset_key.clone(),
                        size_bytes: entry.request.size_bytes,
                        effective_tier: entry.effective_tier,
                        reason: PrefetchDeferReason::InsufficientBandwidth,
                        ready_tick: entry.ready_tick,
                    });
                }
                continue;
            }

            if let Some(entry) = self.pending.remove(&asset_key) {
                self.available_budget_bytes =
                    self.available_budget_bytes.saturating_sub(size_bytes);
                dispatched_bytes = dispatched_bytes.saturating_add(size_bytes);
                self.stats.total_dispatched_bytes =
                    self.stats.total_dispatched_bytes.saturating_add(size_bytes);
                self.stats.total_dispatched_count =
                    self.stats.total_dispatched_count.saturating_add(1);

                let base_tier = entry.request.tier;
                let effective_tier = entry.effective_tier;
                let retry_count = entry.retry_count;

                self.inflight.insert(
                    asset_key.clone(),
                    PrefetchInflightEntry {
                        request: entry.request,
                        effective_tier,
                        dispatched_tick: tick,
                        retry_count,
                    },
                );

                dispatched.push(PrefetchDispatchItem {
                    asset_key,
                    size_bytes,
                    base_tier,
                    effective_tier,
                    priority_key,
                    retry_count,
                });
            }
        }

        deferred.sort_by(|left, right| {
            (left.reason.as_u8(), left.asset_key.as_str())
                .cmp(&(right.reason.as_u8(), right.asset_key.as_str()))
        });

        let remaining_budget_bytes = self.available_budget_bytes;
        let inflight_count = self.inflight.len();
        let pending_count = self.pending.len();
        let plan_hash = compute_dispatch_plan_hash(
            tick,
            &dispatched,
            &deferred,
            dispatched_bytes,
            remaining_budget_bytes,
            inflight_count,
            pending_count,
            aging_promotions_this_tick,
        );

        Ok(PrefetchTickDispatchPlan {
            tick,
            dispatched,
            deferred,
            dispatched_bytes,
            remaining_budget_bytes,
            inflight_count,
            pending_count,
            aging_promotions_this_tick,
            plan_hash,
        })
    }

    pub fn reset(&mut self) {
        self.logical_tick = 0;
        self.last_replenish_tick = None;
        self.available_budget_bytes = 0;
        self.pending.clear();
        self.inflight.clear();
        self.stats = PrefetchSchedulerStats::default();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(
            &self.config,
            self.logical_tick,
            self.last_replenish_tick,
            self.available_budget_bytes,
            &self.pending,
            &self.inflight,
            &self.stats,
        )
    }

    #[must_use]
    pub fn snapshot(&self) -> PrefetchSchedulerSnapshot {
        let state_hash = self.state_hash();
        PrefetchSchedulerSnapshot {
            config: self.config,
            logical_tick: self.logical_tick,
            last_replenish_tick: self.last_replenish_tick,
            available_budget_bytes: self.available_budget_bytes,
            pending: self.pending.clone(),
            inflight: self.inflight.clone(),
            stats: self.stats.clone(),
            state_hash,
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &PrefetchSchedulerSnapshot) {
        self.config = snapshot.config;
        self.logical_tick = snapshot.logical_tick;
        self.last_replenish_tick = snapshot.last_replenish_tick;
        self.available_budget_bytes = snapshot.available_budget_bytes;
        self.pending = snapshot.pending.clone();
        self.inflight = snapshot.inflight.clone();
        self.stats = snapshot.stats.clone();
    }

    fn replenish_budget(&mut self, tick: u64) {
        let ticks_to_replenish = match self.last_replenish_tick {
            None => 1_u64,
            Some(last_tick) => tick.saturating_sub(last_tick),
        };
        if ticks_to_replenish > 0 {
            let added = ticks_to_replenish.saturating_mul(self.config.bytes_per_tick);
            self.available_budget_bytes = self
                .available_budget_bytes
                .saturating_add(added)
                .min(self.config.burst_capacity_bytes);
            self.last_replenish_tick = Some(tick);
        }
    }

    fn apply_aging_promotions(&mut self, tick: u64) -> u64 {
        let interval = self.config.aging_interval_ticks;
        if interval == 0 {
            return 0;
        }
        let mut promoted_this_tick = 0_u64;
        for entry in self.pending.values_mut() {
            if tick < entry.ready_tick || entry.effective_tier == PrefetchPriorityTier::Critical {
                continue;
            }
            let waited = tick.saturating_sub(entry.last_aged_tick);
            let candidate_steps = waited / interval;
            if candidate_steps == 0 {
                continue;
            }
            let mut applied_steps = 0_u64;
            for _ in 0..candidate_steps {
                let next_tier = entry.effective_tier.escalate_one();
                if next_tier == entry.effective_tier {
                    break;
                }
                entry.effective_tier = next_tier;
                applied_steps = applied_steps.saturating_add(1);
            }
            if applied_steps > 0 {
                entry.last_aged_tick = entry
                    .last_aged_tick
                    .saturating_add(applied_steps.saturating_mul(interval));
                promoted_this_tick = promoted_this_tick.saturating_add(applied_steps);
                self.stats.aging_promotions =
                    self.stats.aging_promotions.saturating_add(applied_steps);
            }
        }
        promoted_this_tick
    }
}

impl PieParticipant for PrefetchBandwidthScheduler {
    fn participant_name(&self) -> &'static str {
        "assets.streaming_prefetch_scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.restore_snapshot(&snapshot);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn write_len_prefixed_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn write_request(hasher: &mut blake3::Hasher, request: &PrefetchRequest) {
    write_len_prefixed_str(hasher, &request.asset_key);
    hasher.update(&request.size_bytes.to_le_bytes());
    hasher.update(&[request.tier.as_u8()]);
    hasher.update(&request.distance_quantized.to_le_bytes());
    hasher.update(&request.visibility_weight.to_le_bytes());
    hasher.update(&request.dependency_depth.to_le_bytes());
    hasher.update(&request.enqueued_tick.to_le_bytes());
}

fn compute_state_hash(
    config: &PrefetchBandwidthConfig,
    logical_tick: u64,
    last_replenish_tick: Option<u64>,
    available_budget_bytes: u64,
    pending: &BTreeMap<String, PrefetchPendingEntry>,
    inflight: &BTreeMap<String, PrefetchInflightEntry>,
    stats: &PrefetchSchedulerStats,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STREAMING_PREFETCH_STATE_HASH_DOMAIN);
    hasher.update(&config.bytes_per_tick.to_le_bytes());
    hasher.update(&config.burst_capacity_bytes.to_le_bytes());
    let max_inflight = u64::try_from(config.max_concurrent_inflight).unwrap_or(u64::MAX);
    hasher.update(&max_inflight.to_le_bytes());
    hasher.update(&config.aging_interval_ticks.to_le_bytes());
    hasher.update(&config.base_retry_backoff_ticks.to_le_bytes());
    hasher.update(&config.max_retry_backoff_ticks.to_le_bytes());
    hasher.update(&config.max_retries.to_le_bytes());

    hasher.update(&logical_tick.to_le_bytes());
    match last_replenish_tick {
        None => {
            hasher.update(&[0_u8]);
        }
        Some(tick) => {
            hasher.update(&[1_u8]);
            hasher.update(&tick.to_le_bytes());
        }
    }
    hasher.update(&available_budget_bytes.to_le_bytes());

    let pending_len = u64::try_from(pending.len()).unwrap_or(u64::MAX);
    hasher.update(&pending_len.to_le_bytes());
    for entry in pending.values() {
        write_request(&mut hasher, &entry.request);
        hasher.update(&[entry.effective_tier.as_u8()]);
        hasher.update(&entry.last_aged_tick.to_le_bytes());
        hasher.update(&entry.ready_tick.to_le_bytes());
        hasher.update(&entry.retry_count.to_le_bytes());
    }

    let inflight_len = u64::try_from(inflight.len()).unwrap_or(u64::MAX);
    hasher.update(&inflight_len.to_le_bytes());
    for entry in inflight.values() {
        write_request(&mut hasher, &entry.request);
        hasher.update(&[entry.effective_tier.as_u8()]);
        hasher.update(&entry.dispatched_tick.to_le_bytes());
        hasher.update(&entry.retry_count.to_le_bytes());
    }

    hasher.update(&stats.total_dispatched_bytes.to_le_bytes());
    hasher.update(&stats.total_dispatched_count.to_le_bytes());
    hasher.update(&stats.total_completed_count.to_le_bytes());
    hasher.update(&stats.total_cancelled_count.to_le_bytes());
    hasher.update(&stats.total_retries_scheduled.to_le_bytes());
    hasher.update(&stats.total_failed_exhausted.to_le_bytes());
    hasher.update(&stats.aging_promotions.to_le_bytes());
    hasher.update(&stats.throttled_deferrals.to_le_bytes());
    hasher.update(&stats.deferred_by_bandwidth.to_le_bytes());
    hasher.update(&stats.deferred_by_concurrency.to_le_bytes());

    *hasher.finalize().as_bytes()
}

#[expect(clippy::too_many_arguments)]
fn compute_dispatch_plan_hash(
    tick: u64,
    dispatched: &[PrefetchDispatchItem],
    deferred: &[PrefetchDeferredItem],
    dispatched_bytes: u64,
    remaining_budget_bytes: u64,
    inflight_count: usize,
    pending_count: usize,
    aging_promotions_this_tick: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STREAMING_PREFETCH_PLAN_HASH_DOMAIN);
    hasher.update(&tick.to_le_bytes());

    let dispatched_len = u64::try_from(dispatched.len()).unwrap_or(u64::MAX);
    hasher.update(&dispatched_len.to_le_bytes());
    for item in dispatched {
        write_len_prefixed_str(&mut hasher, &item.asset_key);
        hasher.update(&item.size_bytes.to_le_bytes());
        hasher.update(&[item.base_tier.as_u8(), item.effective_tier.as_u8()]);
        hasher.update(&[item.priority_key.effective_tier_rank]);
        hasher.update(&item.priority_key.inverted_visibility_weight.to_le_bytes());
        hasher.update(&item.priority_key.distance_quantized.to_le_bytes());
        hasher.update(&item.priority_key.dependency_depth.to_le_bytes());
        hasher.update(&item.priority_key.enqueued_tick.to_le_bytes());
        hasher.update(&item.retry_count.to_le_bytes());
    }

    let deferred_len = u64::try_from(deferred.len()).unwrap_or(u64::MAX);
    hasher.update(&deferred_len.to_le_bytes());
    for item in deferred {
        write_len_prefixed_str(&mut hasher, &item.asset_key);
        hasher.update(&item.size_bytes.to_le_bytes());
        hasher.update(&[item.effective_tier.as_u8(), item.reason.as_u8()]);
        hasher.update(&item.ready_tick.to_le_bytes());
    }

    hasher.update(&dispatched_bytes.to_le_bytes());
    hasher.update(&remaining_budget_bytes.to_le_bytes());
    let inflight_u64 = u64::try_from(inflight_count).unwrap_or(u64::MAX);
    let pending_u64 = u64::try_from(pending_count).unwrap_or(u64::MAX);
    hasher.update(&inflight_u64.to_le_bytes());
    hasher.update(&pending_u64.to_le_bytes());
    hasher.update(&aging_promotions_this_tick.to_le_bytes());

    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_zero_rates_and_invalid_bounds() {
        assert!(matches!(
            PrefetchBandwidthScheduler::new(PrefetchBandwidthConfig::new(0, 1024, 4)),
            Err(PrefetchError::InvalidConfig { .. })
        ));
        assert!(matches!(
            PrefetchBandwidthScheduler::new(PrefetchBandwidthConfig::new(2048, 1024, 4)),
            Err(PrefetchError::InvalidConfig { .. })
        ));
        assert!(matches!(
            PrefetchBandwidthScheduler::new(PrefetchBandwidthConfig::new(1024, 2048, 0)),
            Err(PrefetchError::InvalidConfig { .. })
        ));
        assert!(matches!(
            PrefetchBandwidthScheduler::new(
                PrefetchBandwidthConfig::new(1024, 2048, 2).with_retry_policy(8, 4, 2)
            ),
            Err(PrefetchError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn priority_key_orders_by_tier_visibility_distance_depth_tick_and_lexicographical_key() {
        let mut scheduler =
            PrefetchBandwidthScheduler::new(PrefetchBandwidthConfig::new(10_000, 10_000, 16))
                .expect("valid config");

        scheduler
            .enqueue(PrefetchRequest::new(
                "textures/zebra.ktx2",
                100,
                PrefetchPriorityTier::Normal,
                50,
                500,
                1,
                0,
            ))
            .expect("enqueue zebra");
        scheduler
            .enqueue(PrefetchRequest::new(
                "textures/alpha.ktx2",
                100,
                PrefetchPriorityTier::Normal,
                50,
                500,
                1,
                0,
            ))
            .expect("enqueue alpha");
        scheduler
            .enqueue(PrefetchRequest::new(
                "meshes/lod0.glb",
                100,
                PrefetchPriorityTier::Lod,
                200,
                100,
                2,
                0,
            ))
            .expect("enqueue lod");
        scheduler
            .enqueue(PrefetchRequest::new(
                "shaders/core.spv",
                100,
                PrefetchPriorityTier::Critical,
                999,
                1,
                5,
                0,
            ))
            .expect("enqueue critical");
        scheduler
            .enqueue(PrefetchRequest::new(
                "audio/ambient.ogg",
                100,
                PrefetchPriorityTier::Speculative,
                1,
                u16::MAX,
                0,
                0,
            ))
            .expect("enqueue speculative");

        let plan = scheduler.plan_tick_dispatches(0).expect("plan tick 0");
        assert_eq!(
            plan.dispatched_keys(),
            vec![
                "shaders/core.spv",
                "meshes/lod0.glb",
                "textures/alpha.ktx2",
                "textures/zebra.ktx2",
                "audio/ambient.ogg",
            ]
        );
    }

    #[test]
    fn token_bucket_throttling_and_burst_capacity_cap() {
        let config = PrefetchBandwidthConfig::new(1000, 2500, 8).with_aging_interval_ticks(0);
        let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");

        let tick0 = scheduler.plan_tick_dispatches(0).expect("tick 0");
        assert_eq!(tick0.remaining_budget_bytes, 1000);

        let tick1 = scheduler.plan_tick_dispatches(1).expect("tick 1");
        assert_eq!(tick1.remaining_budget_bytes, 2000);

        let tick5 = scheduler.plan_tick_dispatches(5).expect("tick 5");
        assert_eq!(tick5.remaining_budget_bytes, 2500);

        scheduler
            .enqueue(PrefetchRequest::new(
                "a_big.bin",
                2000,
                PrefetchPriorityTier::Critical,
                0,
                100,
                0,
                5,
            ))
            .expect("enqueue big");
        scheduler
            .enqueue(PrefetchRequest::new(
                "b_medium.bin",
                1000,
                PrefetchPriorityTier::Normal,
                0,
                100,
                0,
                5,
            ))
            .expect("enqueue medium");
        scheduler
            .enqueue(PrefetchRequest::new(
                "c_small.bin",
                500,
                PrefetchPriorityTier::Speculative,
                0,
                100,
                0,
                5,
            ))
            .expect("enqueue small");

        let dispatch_tick5 = scheduler.plan_tick_dispatches(5).expect("same tick 5");
        assert_eq!(
            dispatch_tick5.dispatched_keys(),
            vec!["a_big.bin", "c_small.bin"]
        );
        assert_eq!(dispatch_tick5.dispatched_bytes, 2500);
        assert_eq!(dispatch_tick5.remaining_budget_bytes, 0);
        assert_eq!(scheduler.stats().throttled_deferrals, 1);
        assert_eq!(scheduler.stats().deferred_by_bandwidth, 1);

        let dispatch_tick6 = scheduler.plan_tick_dispatches(6).expect("tick 6");
        assert_eq!(dispatch_tick6.dispatched_keys(), vec!["b_medium.bin"]);
        assert_eq!(dispatch_tick6.remaining_budget_bytes, 0);
    }

    #[test]
    fn pie_participant_capture_reset_and_restore_roundtrip() {
        let config = PrefetchBandwidthConfig::new(2048, 4096, 4);
        let mut scheduler = PrefetchBandwidthScheduler::new(config).expect("valid config");
        scheduler
            .enqueue(PrefetchRequest::new(
                "models/hero.glb",
                1024,
                PrefetchPriorityTier::Critical,
                10,
                800,
                0,
                0,
            ))
            .expect("enqueue hero");
        let _ = scheduler.plan_tick_dispatches(0).expect("plan tick 0");

        let baseline_hash = PieParticipant::state_hash(&scheduler);
        scheduler.capture_pie_snapshot();

        scheduler
            .enqueue(PrefetchRequest::new(
                "textures/transient.png",
                512,
                PrefetchPriorityTier::Speculative,
                100,
                10,
                1,
                1,
            ))
            .expect("enqueue transient");
        let _ = scheduler.plan_tick_dispatches(1).expect("plan tick 1");
        assert_ne!(PieParticipant::state_hash(&scheduler), baseline_hash);

        scheduler.reset_pie_state();
        assert_eq!(scheduler.logical_tick(), 0);
        assert_eq!(scheduler.available_budget_bytes(), 0);
        assert_eq!(scheduler.pending_len(), 0);
        assert_eq!(scheduler.inflight_len(), 0);
        assert_eq!(scheduler.stats().total_dispatched_bytes, 0);

        scheduler.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&scheduler), baseline_hash);
        assert_eq!(scheduler.inflight_len(), 1);
    }
}
