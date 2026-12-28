use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const DEFAULT_STREAMING_MAX_BYTES_PER_TICK: u64 = 4 * 1024 * 1024;
pub const DEFAULT_STREAMING_HIGH_WATERMARK_BYTES: u64 = 56 * 1024 * 1024;
pub const DEFAULT_STREAMING_LOW_WATERMARK_BYTES: u64 = 48 * 1024 * 1024;
pub const DEFAULT_STREAMING_HARD_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_PROTECTED_REF_COUNT_THRESHOLD: u32 = 1;
pub const DISTANCE_QUANTIZATION_SCALE: f64 = 1000.0;

pub const STREAMING_EVICTION_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:streaming-eviction-state:v1";
pub const STREAMING_EVICTION_PLAN_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:streaming-eviction-plan:v1";

#[must_use]
pub fn quantize_distance_score(distance: f32) -> u32 {
    if distance.is_nan() || (distance.is_infinite() && distance.is_sign_positive()) {
        return u32::MAX;
    }
    if distance <= 0.0 {
        return 0;
    }
    let scaled = (f64::from(distance) * DISTANCE_QUANTIZATION_SCALE).round();
    if !scaled.is_finite() || scaled >= f64::from(u32::MAX) {
        return u32::MAX;
    }
    if scaled <= 0.0 {
        return 0;
    }
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        scaled as u32
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum StreamingLoadTier {
    Background = 0,
    Prefetch = 1,
    #[default]
    Visible = 2,
    Critical = 3,
}

impl StreamingLoadTier {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Background => 0,
            Self::Prefetch => 1,
            Self::Visible => 2,
            Self::Critical => 3,
        }
    }

    #[must_use]
    pub const fn dispatch_rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::Visible => 1,
            Self::Prefetch => 2,
            Self::Background => 3,
        }
    }

    #[must_use]
    pub const fn eviction_rank(self) -> u8 {
        match self {
            Self::Background => 0,
            Self::Prefetch => 1,
            Self::Visible => 2,
            Self::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StreamingDispatchKey {
    pub tier_rank: u8,
    pub distance_score: u32,
    pub asset_key: String,
}

impl StreamingDispatchKey {
    #[must_use]
    pub fn from_parts(
        tier: StreamingLoadTier,
        distance_score: u32,
        asset_key: impl Into<String>,
    ) -> Self {
        Self {
            tier_rank: tier.dispatch_rank(),
            distance_score,
            asset_key: asset_key.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingLoadRequest {
    pub asset_key: String,
    pub size_bytes: u64,
    pub tier: StreamingLoadTier,
    pub distance_score: u32,
    pub initial_ref_count: u32,
    pub pin_on_load: bool,
}

impl StreamingLoadRequest {
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        size_bytes: u64,
        tier: StreamingLoadTier,
        distance_score: u32,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            size_bytes,
            tier,
            distance_score,
            initial_ref_count: 0,
            pin_on_load: false,
        }
    }

    #[must_use]
    pub fn from_distance(
        asset_key: impl Into<String>,
        size_bytes: u64,
        tier: StreamingLoadTier,
        distance: f32,
    ) -> Self {
        Self::new(
            asset_key,
            size_bytes,
            tier,
            quantize_distance_score(distance),
        )
    }

    #[must_use]
    pub const fn with_initial_ref_count(mut self, initial_ref_count: u32) -> Self {
        self.initial_ref_count = initial_ref_count;
        self
    }

    #[must_use]
    pub const fn with_pin_on_load(mut self, pin_on_load: bool) -> Self {
        self.pin_on_load = pin_on_load;
        self
    }

    #[must_use]
    pub fn dispatch_key(&self) -> StreamingDispatchKey {
        StreamingDispatchKey::from_parts(self.tier, self.distance_score, self.asset_key.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentAssetRecord {
    pub asset_key: String,
    pub size_bytes: u64,
    pub tier: StreamingLoadTier,
    pub last_access_tick: u64,
    pub ref_count: u32,
    pub pinned: bool,
}

impl ResidentAssetRecord {
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        size_bytes: u64,
        tier: StreamingLoadTier,
        last_access_tick: u64,
        ref_count: u32,
        pinned: bool,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            size_bytes,
            tier,
            last_access_tick,
            ref_count,
            pinned,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingEvictionConfig {
    pub max_bytes_per_tick: u64,
    pub high_watermark_bytes: u64,
    pub low_watermark_bytes: u64,
    pub hard_budget_bytes: u64,
    pub protected_ref_count_threshold: u32,
}

impl Default for StreamingEvictionConfig {
    fn default() -> Self {
        Self {
            max_bytes_per_tick: DEFAULT_STREAMING_MAX_BYTES_PER_TICK,
            high_watermark_bytes: DEFAULT_STREAMING_HIGH_WATERMARK_BYTES,
            low_watermark_bytes: DEFAULT_STREAMING_LOW_WATERMARK_BYTES,
            hard_budget_bytes: DEFAULT_STREAMING_HARD_BUDGET_BYTES,
            protected_ref_count_threshold: DEFAULT_PROTECTED_REF_COUNT_THRESHOLD,
        }
    }
}

impl StreamingEvictionConfig {
    #[must_use]
    pub const fn new(
        max_bytes_per_tick: u64,
        low_watermark_bytes: u64,
        high_watermark_bytes: u64,
        hard_budget_bytes: u64,
    ) -> Self {
        Self {
            max_bytes_per_tick,
            high_watermark_bytes,
            low_watermark_bytes,
            hard_budget_bytes,
            protected_ref_count_threshold: DEFAULT_PROTECTED_REF_COUNT_THRESHOLD,
        }
    }

    #[must_use]
    pub const fn with_protected_ref_count_threshold(
        mut self,
        protected_ref_count_threshold: u32,
    ) -> Self {
        self.protected_ref_count_threshold = protected_ref_count_threshold;
        self
    }

    pub fn validate(&self) -> Result<(), StreamingEvictionError> {
        if self.max_bytes_per_tick == 0 {
            return Err(StreamingEvictionError::InvalidConfig {
                reason: "max_bytes_per_tick must be greater than zero",
            });
        }
        if self.hard_budget_bytes == 0 {
            return Err(StreamingEvictionError::InvalidConfig {
                reason: "hard_budget_bytes must be greater than zero",
            });
        }
        if self.low_watermark_bytes > self.high_watermark_bytes {
            return Err(StreamingEvictionError::InvalidConfig {
                reason: "low_watermark_bytes must not exceed high_watermark_bytes",
            });
        }
        if self.high_watermark_bytes > self.hard_budget_bytes {
            return Err(StreamingEvictionError::InvalidConfig {
                reason: "high_watermark_bytes must not exceed hard_budget_bytes",
            });
        }
        if self.protected_ref_count_threshold == 0 {
            return Err(StreamingEvictionError::InvalidConfig {
                reason: "protected_ref_count_threshold must be greater than zero",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamingEvictionError {
    EmptyAssetKey,
    InvalidConfig {
        reason: &'static str,
    },
    DuplicateResidentAsset {
        asset_key: String,
    },
    AssetNotFound {
        asset_key: String,
    },
    NonMonotonicTick {
        current_tick: u64,
        requested_tick: u64,
    },
    SizeOverflow,
}

impl fmt::Display for StreamingEvictionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAssetKey => write!(f, "streaming asset key must not be empty"),
            Self::InvalidConfig { reason } => {
                write!(f, "invalid streaming eviction config: {reason}")
            }
            Self::DuplicateResidentAsset { asset_key } => {
                write!(f, "resident asset already registered: `{asset_key}`")
            }
            Self::AssetNotFound { asset_key } => {
                write!(f, "streaming asset not found: `{asset_key}`")
            }
            Self::NonMonotonicTick {
                current_tick,
                requested_tick,
            } => write!(
                f,
                "streaming logical tick must be monotonic: current={current_tick}, requested={requested_tick}"
            ),
            Self::SizeOverflow => write!(f, "streaming residency byte counter overflow"),
        }
    }
}

impl Error for StreamingEvictionError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamingEnqueueOutcome {
    Enqueued,
    Updated,
    AlreadyResident,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StreamingDeferReason {
    TickByteBudgetExceeded = 0,
    ResidencyBudgetPressure = 1,
    ExceedsSingleTickLimit = 2,
}

impl StreamingDeferReason {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::TickByteBudgetExceeded => 0,
            Self::ResidencyBudgetPressure => 1,
            Self::ExceedsSingleTickLimit => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StreamingEvictionReason {
    HighWatermarkExceeded = 0,
    IncomingLoadPressure = 1,
}

impl StreamingEvictionReason {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::HighWatermarkExceeded => 0,
            Self::IncomingLoadPressure => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BudgetPressureSeverity {
    HighWatermarkExceeded = 0,
    HardBudgetExceeded = 1,
}

impl BudgetPressureSeverity {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::HighWatermarkExceeded => 0,
            Self::HardBudgetExceeded => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledLoadRecord {
    pub asset_key: String,
    pub size_bytes: u64,
    pub tier: StreamingLoadTier,
    pub distance_score: u32,
    pub dispatch_key: StreamingDispatchKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredLoadRecord {
    pub asset_key: String,
    pub size_bytes: u64,
    pub tier: StreamingLoadTier,
    pub distance_score: u32,
    pub reason: StreamingDeferReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictedAssetRecord {
    pub asset_key: String,
    pub size_bytes: u64,
    pub tier: StreamingLoadTier,
    pub last_access_tick: u64,
    pub reason: StreamingEvictionReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPressureDiagnostic {
    pub tick: u64,
    pub severity: BudgetPressureSeverity,
    pub resident_bytes: u64,
    pub low_watermark_bytes: u64,
    pub high_watermark_bytes: u64,
    pub hard_budget_bytes: u64,
    pub deficit_bytes: u64,
    pub pinned_bytes: u64,
    pub pinned_count: usize,
    pub ref_protected_bytes: u64,
    pub ref_protected_count: usize,
    pub evictable_remaining_bytes: u64,
    pub blocked_request_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingEvictionAuditEntry {
    pub tick: u64,
    pub scheduled_keys: Vec<String>,
    pub deferred_keys: Vec<String>,
    pub evicted_keys: Vec<String>,
    pub scheduled_bytes: u64,
    pub reclaimed_bytes: u64,
    pub resident_bytes_after: u64,
    pub budget_pressure: Option<BudgetPressureDiagnostic>,
    pub plan_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingEvictionTickPlan {
    pub tick: u64,
    pub scheduled_loads: Vec<ScheduledLoadRecord>,
    pub deferred_loads: Vec<DeferredLoadRecord>,
    pub evicted_assets: Vec<EvictedAssetRecord>,
    pub scheduled_bytes: u64,
    pub reclaimed_bytes: u64,
    pub resident_bytes_before: u64,
    pub resident_bytes_after: u64,
    pub remaining_tick_budget_bytes: u64,
    pub pending_queue_len: usize,
    pub resident_asset_count: usize,
    pub budget_pressure: Option<BudgetPressureDiagnostic>,
    pub plan_hash: [u8; 32],
}

impl StreamingEvictionTickPlan {
    #[must_use]
    pub fn scheduled_keys(&self) -> Vec<&str> {
        self.scheduled_loads
            .iter()
            .map(|item| item.asset_key.as_str())
            .collect()
    }

    #[must_use]
    pub fn evicted_keys(&self) -> Vec<&str> {
        self.evicted_assets
            .iter()
            .map(|item| item.asset_key.as_str())
            .collect()
    }

    #[must_use]
    pub fn deferred_keys(&self) -> Vec<&str> {
        self.deferred_loads
            .iter()
            .map(|item| item.asset_key.as_str())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingEvictionSnapshot {
    pub config: StreamingEvictionConfig,
    pub logical_tick: u64,
    pub queue: BTreeMap<String, StreamingLoadRequest>,
    pub resident: BTreeMap<String, ResidentAssetRecord>,
    pub audit_log: Vec<StreamingEvictionAuditEntry>,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StreamingEvictionPlanner {
    config: StreamingEvictionConfig,
    logical_tick: u64,
    queue: BTreeMap<String, StreamingLoadRequest>,
    resident: BTreeMap<String, ResidentAssetRecord>,
    pinned_keys: BTreeSet<String>,
    audit_log: Vec<StreamingEvictionAuditEntry>,
    pie_snapshot: Option<StreamingEvictionSnapshot>,
}

impl StreamingEvictionPlanner {
    pub fn new(config: StreamingEvictionConfig) -> Result<Self, StreamingEvictionError> {
        config.validate()?;
        Ok(Self {
            config,
            logical_tick: 0,
            queue: BTreeMap::new(),
            resident: BTreeMap::new(),
            pinned_keys: BTreeSet::new(),
            audit_log: Vec::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &StreamingEvictionConfig {
        &self.config
    }

    pub fn set_config(
        &mut self,
        config: StreamingEvictionConfig,
    ) -> Result<(), StreamingEvictionError> {
        config.validate()?;
        self.config = config;
        Ok(())
    }

    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    #[must_use]
    pub fn queue(&self) -> &BTreeMap<String, StreamingLoadRequest> {
        &self.queue
    }

    #[must_use]
    pub fn resident(&self) -> &BTreeMap<String, ResidentAssetRecord> {
        &self.resident
    }

    #[must_use]
    pub fn pinned_keys(&self) -> &BTreeSet<String> {
        &self.pinned_keys
    }

    #[must_use]
    pub fn audit_log(&self) -> &[StreamingEvictionAuditEntry] {
        &self.audit_log
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    #[must_use]
    pub fn resident_len(&self) -> usize {
        self.resident.len()
    }

    #[must_use]
    pub fn resident_bytes(&self) -> u64 {
        self.resident
            .values()
            .fold(0_u64, |acc, item| acc.saturating_add(item.size_bytes))
    }

    #[must_use]
    pub fn is_resident(&self, asset_key: &str) -> bool {
        self.resident.contains_key(asset_key)
    }

    #[must_use]
    pub fn is_pinned(&self, asset_key: &str) -> bool {
        self.pinned_keys.contains(asset_key)
    }

    pub fn register_resident(
        &mut self,
        record: ResidentAssetRecord,
    ) -> Result<(), StreamingEvictionError> {
        validate_asset_key(&record.asset_key)?;
        if self.resident.contains_key(&record.asset_key) {
            return Err(StreamingEvictionError::DuplicateResidentAsset {
                asset_key: record.asset_key,
            });
        }
        self.check_resident_overflow_after_change(0, record.size_bytes)?;
        self.queue.remove(&record.asset_key);
        if record.pinned {
            self.pinned_keys.insert(record.asset_key.clone());
        }
        self.resident.insert(record.asset_key.clone(), record);
        Ok(())
    }

    pub fn enqueue_load(
        &mut self,
        request: StreamingLoadRequest,
    ) -> Result<StreamingEnqueueOutcome, StreamingEvictionError> {
        validate_asset_key(&request.asset_key)?;
        if let Some(existing_resident) = self.resident.get_mut(&request.asset_key) {
            existing_resident.last_access_tick =
                existing_resident.last_access_tick.max(self.logical_tick);
            if request.tier > existing_resident.tier {
                existing_resident.tier = request.tier;
            }
            if request.pin_on_load {
                existing_resident.pinned = true;
                self.pinned_keys.insert(request.asset_key);
            }
            return Ok(StreamingEnqueueOutcome::AlreadyResident);
        }

        let key = request.asset_key.clone();
        if let Some(existing) = self.queue.get_mut(&key) {
            let best_tier = existing.tier.max(request.tier);
            let best_distance = existing.distance_score.min(request.distance_score);
            let max_refs = existing.initial_ref_count.max(request.initial_ref_count);
            let pin_on_load = existing.pin_on_load || request.pin_on_load;
            existing.size_bytes = request.size_bytes;
            existing.tier = best_tier;
            existing.distance_score = best_distance;
            existing.initial_ref_count = max_refs;
            existing.pin_on_load = pin_on_load;
            return Ok(StreamingEnqueueOutcome::Updated);
        }

        self.queue.insert(key, request);
        Ok(StreamingEnqueueOutcome::Enqueued)
    }

    pub fn cancel_load(
        &mut self,
        asset_key: &str,
    ) -> Result<StreamingLoadRequest, StreamingEvictionError> {
        self.queue
            .remove(asset_key)
            .ok_or_else(|| StreamingEvictionError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            })
    }

    pub fn touch_resident(
        &mut self,
        asset_key: &str,
        access_tick: u64,
    ) -> Result<(), StreamingEvictionError> {
        let Some(entry) = self.resident.get_mut(asset_key) else {
            return Err(StreamingEvictionError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        entry.last_access_tick = access_tick;
        Ok(())
    }

    pub fn set_pinned(
        &mut self,
        asset_key: &str,
        pinned: bool,
    ) -> Result<(), StreamingEvictionError> {
        let Some(entry) = self.resident.get_mut(asset_key) else {
            return Err(StreamingEvictionError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        entry.pinned = pinned;
        if pinned {
            self.pinned_keys.insert(asset_key.to_owned());
        } else {
            self.pinned_keys.remove(asset_key);
        }
        Ok(())
    }

    pub fn set_ref_count(
        &mut self,
        asset_key: &str,
        ref_count: u32,
    ) -> Result<(), StreamingEvictionError> {
        let Some(entry) = self.resident.get_mut(asset_key) else {
            return Err(StreamingEvictionError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        entry.ref_count = ref_count;
        Ok(())
    }

    pub fn release_resident(
        &mut self,
        asset_key: &str,
    ) -> Result<ResidentAssetRecord, StreamingEvictionError> {
        let Some(removed) = self.resident.remove(asset_key) else {
            return Err(StreamingEvictionError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        self.pinned_keys.remove(asset_key);
        Ok(removed)
    }

    pub fn step_tick(
        &mut self,
        tick: u64,
    ) -> Result<StreamingEvictionTickPlan, StreamingEvictionError> {
        if tick < self.logical_tick {
            return Err(StreamingEvictionError::NonMonotonicTick {
                current_tick: self.logical_tick,
                requested_tick: tick,
            });
        }
        self.logical_tick = tick;

        let resident_bytes_before = self.resident_bytes();
        let mut evicted_assets = Vec::new();
        let mut reclaimed_bytes = 0_u64;

        if self.resident_bytes() > self.config.high_watermark_bytes {
            let reclaimed = self.evict_down_to(
                self.config.low_watermark_bytes,
                StreamingEvictionReason::HighWatermarkExceeded,
                &mut evicted_assets,
            );
            reclaimed_bytes = reclaimed_bytes.saturating_add(reclaimed);
        }

        let mut ordered_requests: Vec<(StreamingDispatchKey, String)> = self
            .queue
            .values()
            .map(|req| (req.dispatch_key(), req.asset_key.clone()))
            .collect();
        ordered_requests.sort_by(|left, right| left.0.cmp(&right.0));

        let mut scheduled_loads = Vec::new();
        let mut deferred_loads = Vec::new();
        let mut scheduled_bytes = 0_u64;
        let mut blocked_request_keys = Vec::new();
        let mut max_blocked_deficit = 0_u64;

        for (dispatch_key, asset_key) in ordered_requests {
            let Some(request) = self.queue.get(&asset_key).cloned() else {
                continue;
            };

            if request.size_bytes > self.config.max_bytes_per_tick {
                deferred_loads.push(DeferredLoadRecord {
                    asset_key: request.asset_key,
                    size_bytes: request.size_bytes,
                    tier: request.tier,
                    distance_score: request.distance_score,
                    reason: StreamingDeferReason::ExceedsSingleTickLimit,
                });
                continue;
            }

            let next_scheduled = scheduled_bytes.saturating_add(request.size_bytes);
            if next_scheduled > self.config.max_bytes_per_tick {
                deferred_loads.push(DeferredLoadRecord {
                    asset_key: request.asset_key,
                    size_bytes: request.size_bytes,
                    tier: request.tier,
                    distance_score: request.distance_score,
                    reason: StreamingDeferReason::TickByteBudgetExceeded,
                });
                continue;
            }

            let current_resident = self.resident_bytes();
            let projected_resident = current_resident.saturating_add(request.size_bytes);
            if projected_resident > self.config.high_watermark_bytes {
                let target_before_load = self
                    .config
                    .low_watermark_bytes
                    .saturating_sub(request.size_bytes);
                let reclaimed = self.evict_down_to(
                    target_before_load,
                    StreamingEvictionReason::IncomingLoadPressure,
                    &mut evicted_assets,
                );
                reclaimed_bytes = reclaimed_bytes.saturating_add(reclaimed);
            }

            let post_eviction_resident = self.resident_bytes();
            let final_projected = post_eviction_resident.saturating_add(request.size_bytes);
            if final_projected > self.config.hard_budget_bytes {
                let deficit = final_projected.saturating_sub(self.config.hard_budget_bytes);
                max_blocked_deficit = max_blocked_deficit.max(deficit);
                blocked_request_keys.push(request.asset_key.clone());
                deferred_loads.push(DeferredLoadRecord {
                    asset_key: request.asset_key,
                    size_bytes: request.size_bytes,
                    tier: request.tier,
                    distance_score: request.distance_score,
                    reason: StreamingDeferReason::ResidencyBudgetPressure,
                });
                continue;
            }

            if self.queue.remove(&asset_key).is_some() {
                scheduled_bytes = next_scheduled;
                if request.pin_on_load {
                    self.pinned_keys.insert(asset_key.clone());
                }
                self.resident.insert(
                    asset_key.clone(),
                    ResidentAssetRecord {
                        asset_key: asset_key.clone(),
                        size_bytes: request.size_bytes,
                        tier: request.tier,
                        last_access_tick: tick,
                        ref_count: request.initial_ref_count,
                        pinned: request.pin_on_load,
                    },
                );
                scheduled_loads.push(ScheduledLoadRecord {
                    asset_key,
                    size_bytes: request.size_bytes,
                    tier: request.tier,
                    distance_score: request.distance_score,
                    dispatch_key,
                });
            }
        }

        if self.resident_bytes() > self.config.high_watermark_bytes {
            let reclaimed = self.evict_down_to(
                self.config.low_watermark_bytes,
                StreamingEvictionReason::HighWatermarkExceeded,
                &mut evicted_assets,
            );
            reclaimed_bytes = reclaimed_bytes.saturating_add(reclaimed);
        }

        deferred_loads.sort_by(|left, right| {
            (left.reason.as_u8(), left.asset_key.as_str())
                .cmp(&(right.reason.as_u8(), right.asset_key.as_str()))
        });
        blocked_request_keys.sort();

        let resident_bytes_after = self.resident_bytes();
        let budget_pressure = self.build_budget_pressure_diagnostic(
            tick,
            resident_bytes_after,
            blocked_request_keys,
            max_blocked_deficit,
        );

        let remaining_tick_budget_bytes = self
            .config
            .max_bytes_per_tick
            .saturating_sub(scheduled_bytes);
        let pending_queue_len = self.queue.len();
        let resident_asset_count = self.resident.len();

        let plan_hash = compute_tick_plan_hash(
            tick,
            &scheduled_loads,
            &deferred_loads,
            &evicted_assets,
            scheduled_bytes,
            reclaimed_bytes,
            resident_bytes_before,
            resident_bytes_after,
            remaining_tick_budget_bytes,
            pending_queue_len,
            resident_asset_count,
            budget_pressure.as_ref(),
        );

        let audit_entry = StreamingEvictionAuditEntry {
            tick,
            scheduled_keys: scheduled_loads
                .iter()
                .map(|item| item.asset_key.clone())
                .collect(),
            deferred_keys: deferred_loads
                .iter()
                .map(|item| item.asset_key.clone())
                .collect(),
            evicted_keys: evicted_assets
                .iter()
                .map(|item| item.asset_key.clone())
                .collect(),
            scheduled_bytes,
            reclaimed_bytes,
            resident_bytes_after,
            budget_pressure: budget_pressure.clone(),
            plan_hash,
        };
        self.audit_log.push(audit_entry);

        Ok(StreamingEvictionTickPlan {
            tick,
            scheduled_loads,
            deferred_loads,
            evicted_assets,
            scheduled_bytes,
            reclaimed_bytes,
            resident_bytes_before,
            resident_bytes_after,
            remaining_tick_budget_bytes,
            pending_queue_len,
            resident_asset_count,
            budget_pressure,
            plan_hash,
        })
    }

    pub fn reset(&mut self) {
        self.logical_tick = 0;
        self.queue.clear();
        self.resident.clear();
        self.pinned_keys.clear();
        self.audit_log.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(
            &self.config,
            self.logical_tick,
            &self.queue,
            &self.resident,
            &self.audit_log,
        )
    }

    #[must_use]
    pub fn snapshot(&self) -> StreamingEvictionSnapshot {
        let state_hash = self.state_hash();
        StreamingEvictionSnapshot {
            config: self.config,
            logical_tick: self.logical_tick,
            queue: self.queue.clone(),
            resident: self.resident.clone(),
            audit_log: self.audit_log.clone(),
            state_hash,
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &StreamingEvictionSnapshot) {
        self.config = snapshot.config;
        self.logical_tick = snapshot.logical_tick;
        self.queue = snapshot.queue.clone();
        self.resident = snapshot.resident.clone();
        self.audit_log = snapshot.audit_log.clone();
        self.pinned_keys.clear();
        for entry in self.resident.values() {
            if entry.pinned {
                self.pinned_keys.insert(entry.asset_key.clone());
            }
        }
    }

    fn is_protected(&self, entry: &ResidentAssetRecord) -> bool {
        entry.pinned || entry.ref_count >= self.config.protected_ref_count_threshold
    }

    fn evict_down_to(
        &mut self,
        target_bytes: u64,
        reason: StreamingEvictionReason,
        evicted_out: &mut Vec<EvictedAssetRecord>,
    ) -> u64 {
        let mut current_bytes = self.resident_bytes();
        if current_bytes <= target_bytes {
            return 0;
        }

        let mut candidates: Vec<(u64, u8, String)> = self
            .resident
            .values()
            .filter(|entry| !self.is_protected(entry) && entry.size_bytes > 0)
            .map(|entry| {
                (
                    entry.last_access_tick,
                    entry.tier.eviction_rank(),
                    entry.asset_key.clone(),
                )
            })
            .collect();
        candidates.sort();

        let mut reclaimed = 0_u64;
        for (_last_tick, _rank, asset_key) in candidates {
            if current_bytes <= target_bytes {
                break;
            }
            if let Some(removed) = self.resident.remove(&asset_key) {
                self.pinned_keys.remove(&asset_key);
                current_bytes = current_bytes.saturating_sub(removed.size_bytes);
                reclaimed = reclaimed.saturating_add(removed.size_bytes);
                evicted_out.push(EvictedAssetRecord {
                    asset_key: removed.asset_key,
                    size_bytes: removed.size_bytes,
                    tier: removed.tier,
                    last_access_tick: removed.last_access_tick,
                    reason,
                });
            }
        }

        reclaimed
    }

    fn build_budget_pressure_diagnostic(
        &self,
        tick: u64,
        resident_bytes: u64,
        blocked_request_keys: Vec<String>,
        max_blocked_deficit: u64,
    ) -> Option<BudgetPressureDiagnostic> {
        let over_hard = resident_bytes > self.config.hard_budget_bytes;
        let over_high = resident_bytes > self.config.high_watermark_bytes;
        let has_blocked = !blocked_request_keys.is_empty();

        if !over_hard && !over_high && !has_blocked {
            return None;
        }

        let severity = if over_hard || has_blocked {
            BudgetPressureSeverity::HardBudgetExceeded
        } else {
            BudgetPressureSeverity::HighWatermarkExceeded
        };

        let mut pinned_bytes = 0_u64;
        let mut pinned_count = 0_usize;
        let mut ref_protected_bytes = 0_u64;
        let mut ref_protected_count = 0_usize;
        let mut evictable_remaining_bytes = 0_u64;

        for entry in self.resident.values() {
            if entry.pinned {
                pinned_bytes = pinned_bytes.saturating_add(entry.size_bytes);
                pinned_count = pinned_count.saturating_add(1);
            } else if entry.ref_count >= self.config.protected_ref_count_threshold {
                ref_protected_bytes = ref_protected_bytes.saturating_add(entry.size_bytes);
                ref_protected_count = ref_protected_count.saturating_add(1);
            } else {
                evictable_remaining_bytes =
                    evictable_remaining_bytes.saturating_add(entry.size_bytes);
            }
        }

        let resident_deficit = if over_hard {
            resident_bytes.saturating_sub(self.config.hard_budget_bytes)
        } else {
            resident_bytes.saturating_sub(self.config.high_watermark_bytes)
        };
        let deficit_bytes = resident_deficit.max(max_blocked_deficit);

        Some(BudgetPressureDiagnostic {
            tick,
            severity,
            resident_bytes,
            low_watermark_bytes: self.config.low_watermark_bytes,
            high_watermark_bytes: self.config.high_watermark_bytes,
            hard_budget_bytes: self.config.hard_budget_bytes,
            deficit_bytes,
            pinned_bytes,
            pinned_count,
            ref_protected_bytes,
            ref_protected_count,
            evictable_remaining_bytes,
            blocked_request_keys,
        })
    }

    fn check_resident_overflow_after_change(
        &self,
        removed_bytes: u64,
        added_bytes: u64,
    ) -> Result<(), StreamingEvictionError> {
        let current_total = self
            .resident
            .values()
            .try_fold(0_u64, |acc, entry| acc.checked_add(entry.size_bytes))
            .ok_or(StreamingEvictionError::SizeOverflow)?;
        let reduced = current_total.saturating_sub(removed_bytes);
        reduced
            .checked_add(added_bytes)
            .ok_or(StreamingEvictionError::SizeOverflow)?;
        Ok(())
    }
}

impl PieParticipant for StreamingEvictionPlanner {
    fn participant_name(&self) -> &'static str {
        "assets.streaming_eviction_planner"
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

fn validate_asset_key(asset_key: &str) -> Result<(), StreamingEvictionError> {
    if asset_key.is_empty() {
        return Err(StreamingEvictionError::EmptyAssetKey);
    }
    Ok(())
}

fn write_len_prefixed_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn write_budget_pressure(hasher: &mut blake3::Hasher, pressure: Option<&BudgetPressureDiagnostic>) {
    match pressure {
        None => {
            hasher.update(&[0_u8]);
        }
        Some(diag) => {
            hasher.update(&[1_u8]);
            hasher.update(&diag.tick.to_le_bytes());
            hasher.update(&[diag.severity.as_u8()]);
            hasher.update(&diag.resident_bytes.to_le_bytes());
            hasher.update(&diag.low_watermark_bytes.to_le_bytes());
            hasher.update(&diag.high_watermark_bytes.to_le_bytes());
            hasher.update(&diag.hard_budget_bytes.to_le_bytes());
            hasher.update(&diag.deficit_bytes.to_le_bytes());
            hasher.update(&diag.pinned_bytes.to_le_bytes());
            let pinned_count = u64::try_from(diag.pinned_count).unwrap_or(u64::MAX);
            hasher.update(&pinned_count.to_le_bytes());
            hasher.update(&diag.ref_protected_bytes.to_le_bytes());
            let ref_count = u64::try_from(diag.ref_protected_count).unwrap_or(u64::MAX);
            hasher.update(&ref_count.to_le_bytes());
            hasher.update(&diag.evictable_remaining_bytes.to_le_bytes());
            let blocked_len = u64::try_from(diag.blocked_request_keys.len()).unwrap_or(u64::MAX);
            hasher.update(&blocked_len.to_le_bytes());
            for key in &diag.blocked_request_keys {
                write_len_prefixed_str(hasher, key);
            }
        }
    }
}

fn compute_state_hash(
    config: &StreamingEvictionConfig,
    logical_tick: u64,
    queue: &BTreeMap<String, StreamingLoadRequest>,
    resident: &BTreeMap<String, ResidentAssetRecord>,
    audit_log: &[StreamingEvictionAuditEntry],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STREAMING_EVICTION_STATE_HASH_DOMAIN);
    hasher.update(&config.max_bytes_per_tick.to_le_bytes());
    hasher.update(&config.high_watermark_bytes.to_le_bytes());
    hasher.update(&config.low_watermark_bytes.to_le_bytes());
    hasher.update(&config.hard_budget_bytes.to_le_bytes());
    hasher.update(&config.protected_ref_count_threshold.to_le_bytes());
    hasher.update(&logical_tick.to_le_bytes());

    let queue_len = u64::try_from(queue.len()).unwrap_or(u64::MAX);
    hasher.update(&queue_len.to_le_bytes());
    for req in queue.values() {
        write_len_prefixed_str(&mut hasher, &req.asset_key);
        hasher.update(&req.size_bytes.to_le_bytes());
        hasher.update(&[req.tier.as_u8()]);
        hasher.update(&req.distance_score.to_le_bytes());
        hasher.update(&req.initial_ref_count.to_le_bytes());
        hasher.update(&[u8::from(req.pin_on_load)]);
    }

    let resident_len = u64::try_from(resident.len()).unwrap_or(u64::MAX);
    hasher.update(&resident_len.to_le_bytes());
    for item in resident.values() {
        write_len_prefixed_str(&mut hasher, &item.asset_key);
        hasher.update(&item.size_bytes.to_le_bytes());
        hasher.update(&[item.tier.as_u8()]);
        hasher.update(&item.last_access_tick.to_le_bytes());
        hasher.update(&item.ref_count.to_le_bytes());
        hasher.update(&[u8::from(item.pinned)]);
    }

    let audit_len = u64::try_from(audit_log.len()).unwrap_or(u64::MAX);
    hasher.update(&audit_len.to_le_bytes());
    for entry in audit_log {
        hasher.update(&entry.tick.to_le_bytes());
        hasher.update(&entry.scheduled_bytes.to_le_bytes());
        hasher.update(&entry.reclaimed_bytes.to_le_bytes());
        hasher.update(&entry.resident_bytes_after.to_le_bytes());
        hasher.update(&entry.plan_hash);
    }

    *hasher.finalize().as_bytes()
}

#[expect(clippy::too_many_arguments)]
fn compute_tick_plan_hash(
    tick: u64,
    scheduled_loads: &[ScheduledLoadRecord],
    deferred_loads: &[DeferredLoadRecord],
    evicted_assets: &[EvictedAssetRecord],
    scheduled_bytes: u64,
    reclaimed_bytes: u64,
    resident_bytes_before: u64,
    resident_bytes_after: u64,
    remaining_tick_budget_bytes: u64,
    pending_queue_len: usize,
    resident_asset_count: usize,
    budget_pressure: Option<&BudgetPressureDiagnostic>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STREAMING_EVICTION_PLAN_HASH_DOMAIN);
    hasher.update(&tick.to_le_bytes());

    let sched_len = u64::try_from(scheduled_loads.len()).unwrap_or(u64::MAX);
    hasher.update(&sched_len.to_le_bytes());
    for item in scheduled_loads {
        write_len_prefixed_str(&mut hasher, &item.asset_key);
        hasher.update(&item.size_bytes.to_le_bytes());
        hasher.update(&[item.tier.as_u8(), item.dispatch_key.tier_rank]);
        hasher.update(&item.distance_score.to_le_bytes());
    }

    let defer_len = u64::try_from(deferred_loads.len()).unwrap_or(u64::MAX);
    hasher.update(&defer_len.to_le_bytes());
    for item in deferred_loads {
        write_len_prefixed_str(&mut hasher, &item.asset_key);
        hasher.update(&item.size_bytes.to_le_bytes());
        hasher.update(&[item.tier.as_u8(), item.reason.as_u8()]);
        hasher.update(&item.distance_score.to_le_bytes());
    }

    let evict_len = u64::try_from(evicted_assets.len()).unwrap_or(u64::MAX);
    hasher.update(&evict_len.to_le_bytes());
    for item in evicted_assets {
        write_len_prefixed_str(&mut hasher, &item.asset_key);
        hasher.update(&item.size_bytes.to_le_bytes());
        hasher.update(&[item.tier.as_u8(), item.reason.as_u8()]);
        hasher.update(&item.last_access_tick.to_le_bytes());
    }

    hasher.update(&scheduled_bytes.to_le_bytes());
    hasher.update(&reclaimed_bytes.to_le_bytes());
    hasher.update(&resident_bytes_before.to_le_bytes());
    hasher.update(&resident_bytes_after.to_le_bytes());
    hasher.update(&remaining_tick_budget_bytes.to_le_bytes());
    let pending_u64 = u64::try_from(pending_queue_len).unwrap_or(u64::MAX);
    let resident_u64 = u64::try_from(resident_asset_count).unwrap_or(u64::MAX);
    hasher.update(&pending_u64.to_le_bytes());
    hasher.update(&resident_u64.to_le_bytes());
    write_budget_pressure(&mut hasher, budget_pressure);

    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantize_distance_handles_nan_inf_negative_and_normal_values() {
        assert_eq!(quantize_distance_score(f32::NAN), u32::MAX);
        assert_eq!(quantize_distance_score(f32::INFINITY), u32::MAX);
        assert_eq!(quantize_distance_score(f32::NEG_INFINITY), 0);
        assert_eq!(quantize_distance_score(-0.0), 0);
        assert_eq!(quantize_distance_score(-12.5), 0);
        assert_eq!(quantize_distance_score(0.0), 0);
        assert_eq!(quantize_distance_score(1.25), 1250);
        assert_eq!(quantize_distance_score(1e20), u32::MAX);
    }

    #[test]
    fn config_validation_rejects_invalid_thresholds() {
        assert!(matches!(
            StreamingEvictionPlanner::new(StreamingEvictionConfig::new(0, 100, 200, 300)),
            Err(StreamingEvictionError::InvalidConfig { .. })
        ));
        assert!(matches!(
            StreamingEvictionPlanner::new(StreamingEvictionConfig::new(100, 250, 200, 300)),
            Err(StreamingEvictionError::InvalidConfig { .. })
        ));
        assert!(matches!(
            StreamingEvictionPlanner::new(StreamingEvictionConfig::new(100, 100, 400, 300)),
            Err(StreamingEvictionError::InvalidConfig { .. })
        ));
        assert!(matches!(
            StreamingEvictionPlanner::new(
                StreamingEvictionConfig::new(100, 100, 200, 300)
                    .with_protected_ref_count_threshold(0)
            ),
            Err(StreamingEvictionError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_state_hash() {
        let config = StreamingEvictionConfig::new(2048, 2048, 3072, 4096);
        let mut planner = StreamingEvictionPlanner::new(config).expect("valid config");
        planner
            .register_resident(ResidentAssetRecord::new(
                "textures/base.ktx2",
                512,
                StreamingLoadTier::Critical,
                1,
                1,
                true,
            ))
            .expect("register base");
        planner
            .enqueue_load(StreamingLoadRequest::from_distance(
                "meshes/prop.glb",
                256,
                StreamingLoadTier::Visible,
                3.5,
            ))
            .expect("enqueue prop");

        let baseline_hash = PieParticipant::state_hash(&planner);
        planner.capture_pie_snapshot();

        let _plan = planner.step_tick(5).expect("step tick 5");
        assert_ne!(PieParticipant::state_hash(&planner), baseline_hash);
        assert_eq!(planner.audit_log().len(), 1);

        planner.reset_pie_state();
        assert_eq!(planner.logical_tick(), 0);
        assert_eq!(planner.resident_len(), 0);
        assert_eq!(planner.pending_len(), 0);
        assert!(planner.audit_log().is_empty());

        planner.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&planner), baseline_hash);
        assert_eq!(planner.resident_len(), 1);
        assert_eq!(planner.pending_len(), 1);
        assert!(planner.is_pinned("textures/base.ktx2"));
        assert!(planner.audit_log().is_empty());
    }
}
