use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

pub const ASSET_LOD_RESIDENCY_PIN_TABLE_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_lod_residency_pin_table.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetLodResidencyBudgetConfig {
    pub high_watermark_bytes: u64,
    pub low_watermark_bytes: u64,
}

impl AssetLodResidencyBudgetConfig {
    pub fn validate(self) -> Result<Self, LodResidencyPinError> {
        if self.high_watermark_bytes == 0 || self.low_watermark_bytes > self.high_watermark_bytes {
            return Err(LodResidencyPinError::InvalidBudgetConfig {
                high_watermark_bytes: self.high_watermark_bytes,
                low_watermark_bytes: self.low_watermark_bytes,
            });
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LodLevelByteCost {
    pub lod: u8,
    pub resident_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LodResidencyAssetSpec {
    pub asset_id: u64,
    pub levels: Vec<LodLevelByteCost>,
    pub initial_lod: u8,
    pub floor_lod: u8,
    pub allow_eviction: bool,
    pub initial_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LodResidencyReason {
    BudgetHighWatermark,
    ExplicitRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LodResidencyDirective {
    Demote {
        asset_id: u64,
        from_lod: u8,
        to_lod: u8,
        freed_bytes: u64,
        reason: LodResidencyReason,
    },
    Evict {
        asset_id: u64,
        from_lod: u8,
        freed_bytes: u64,
        reason: LodResidencyReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetEnforcementReport {
    pub triggered: bool,
    pub tick: u64,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub freed_bytes: u64,
    pub directives: Vec<LodResidencyDirective>,
    pub remaining_over_low_watermark: u64,
    pub remaining_over_high_watermark: u64,
    pub budget_constrained_by_pins_or_floor: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LodRequestOutcome {
    pub asset_id: u64,
    pub previous_lod: Option<u8>,
    pub current_lod: u8,
    pub byte_delta_added: u64,
    pub byte_delta_freed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetLodResidencySummary {
    pub asset_id: u64,
    pub current_lod: Option<u8>,
    pub floor_lod: u8,
    pub allow_eviction: bool,
    pub effective_pinned_lod: Option<u8>,
    pub active_pin_refs: u64,
    pub resident_bytes: u64,
    pub last_access_tick: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetLodResidencyStats {
    pub tracked_asset_count: usize,
    pub resident_asset_count: usize,
    pub evicted_asset_count: usize,
    pub pinned_asset_count: usize,
    pub total_active_pin_refs: u64,
    pub total_resident_bytes: u64,
    pub high_watermark_bytes: u64,
    pub low_watermark_bytes: u64,
    pub cache_hit_count: u64,
    pub cache_miss_count: u64,
    pub pin_acquire_count: u64,
    pub pin_release_count: u64,
    pub demotion_count: u64,
    pub eviction_count: u64,
    pub total_freed_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LodResidencyPinError {
    InvalidBudgetConfig {
        high_watermark_bytes: u64,
        low_watermark_bytes: u64,
    },
    EmptyLodLevels {
        asset_id: u64,
    },
    DuplicateLodLevel {
        asset_id: u64,
        lod: u8,
    },
    NonMonotonicLodCost {
        asset_id: u64,
        finer_lod: u8,
        finer_bytes: u64,
        coarser_lod: u8,
        coarser_bytes: u64,
    },
    UnknownLodLevel {
        asset_id: u64,
        lod: u8,
    },
    InitialLodBelowFloor {
        asset_id: u64,
        initial_lod: u8,
        floor_lod: u8,
    },
    AssetAlreadyRegistered {
        asset_id: u64,
    },
    AssetNotFound {
        asset_id: u64,
    },
    PinBelowFloor {
        asset_id: u64,
        lod: u8,
        floor_lod: u8,
    },
    PinOverflow {
        asset_id: u64,
        holder_id: u64,
        lod: u8,
    },
    PinNotFound {
        asset_id: u64,
        holder_id: u64,
        lod: u8,
    },
    DemotionBlockedByPin {
        asset_id: u64,
        requested_lod: u8,
        effective_pinned_lod: u8,
    },
    DemotionBelowFloor {
        asset_id: u64,
        requested_lod: u8,
        floor_lod: u8,
    },
}

impl fmt::Display for LodResidencyPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudgetConfig {
                high_watermark_bytes,
                low_watermark_bytes,
            } => write!(
                f,
                "invalid LOD residency budget config: low={low_watermark_bytes}, high={high_watermark_bytes}"
            ),
            Self::EmptyLodLevels { asset_id } => {
                write!(f, "asset {asset_id} must declare at least one LOD level")
            }
            Self::DuplicateLodLevel { asset_id, lod } => {
                write!(f, "asset {asset_id} declared duplicate LOD level {lod}")
            }
            Self::NonMonotonicLodCost {
                asset_id,
                finer_lod,
                finer_bytes,
                coarser_lod,
                coarser_bytes,
            } => write!(
                f,
                "asset {asset_id} LOD {finer_lod} ({finer_bytes} bytes) must be >= coarser LOD {coarser_lod} ({coarser_bytes} bytes)"
            ),
            Self::UnknownLodLevel { asset_id, lod } => {
                write!(f, "asset {asset_id} has no registered LOD level {lod}")
            }
            Self::InitialLodBelowFloor {
                asset_id,
                initial_lod,
                floor_lod,
            } => write!(
                f,
                "asset {asset_id} initial LOD {initial_lod} is coarser than floor LOD {floor_lod}"
            ),
            Self::AssetAlreadyRegistered { asset_id } => {
                write!(f, "asset {asset_id} is already registered")
            }
            Self::AssetNotFound { asset_id } => {
                write!(f, "asset {asset_id} is not registered")
            }
            Self::PinBelowFloor {
                asset_id,
                lod,
                floor_lod,
            } => write!(
                f,
                "asset {asset_id} cannot pin LOD {lod} coarser than floor LOD {floor_lod}"
            ),
            Self::PinOverflow {
                asset_id,
                holder_id,
                lod,
            } => write!(
                f,
                "asset {asset_id} pin refcount overflow for holder {holder_id} at LOD {lod}"
            ),
            Self::PinNotFound {
                asset_id,
                holder_id,
                lod,
            } => write!(
                f,
                "asset {asset_id} has no active pin for holder {holder_id} at LOD {lod}"
            ),
            Self::DemotionBlockedByPin {
                asset_id,
                requested_lod,
                effective_pinned_lod,
            } => write!(
                f,
                "asset {asset_id} cannot demote to LOD {requested_lod}: pinned at LOD {effective_pinned_lod}"
            ),
            Self::DemotionBelowFloor {
                asset_id,
                requested_lod,
                floor_lod,
            } => write!(
                f,
                "asset {asset_id} cannot demote to LOD {requested_lod}: floor LOD is {floor_lod}"
            ),
        }
    }
}

impl Error for LodResidencyPinError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AssetLodResidencyRecord {
    lod_costs: BTreeMap<u8, u64>,
    floor_lod: u8,
    allow_eviction: bool,
    current_lod: Option<u8>,
    last_access_tick: u64,
    holder_pins: BTreeMap<(u64, u8), u32>,
}

impl AssetLodResidencyRecord {
    #[must_use]
    fn resident_bytes(&self) -> u64 {
        self.current_lod
            .and_then(|lod| self.lod_costs.get(&lod).copied())
            .unwrap_or(0)
    }

    #[must_use]
    fn effective_pinned_lod(&self) -> Option<u8> {
        self.holder_pins.keys().map(|&(_, lod)| lod).min()
    }

    #[must_use]
    fn active_pin_refs(&self) -> u64 {
        self.holder_pins
            .values()
            .fold(0u64, |acc, &count| acc.saturating_add(u64::from(count)))
    }

    #[must_use]
    fn is_pinned(&self) -> bool {
        !self.holder_pins.is_empty()
    }

    #[must_use]
    fn max_allowed_demotion_lod(&self) -> u8 {
        match self.effective_pinned_lod() {
            Some(pinned_lod) => pinned_lod.min(self.floor_lod),
            None => self.floor_lod,
        }
    }

    #[must_use]
    fn next_coarser_allowed_lod(&self) -> Option<(u8, u64)> {
        let current = self.current_lod?;
        let limit = self.max_allowed_demotion_lod();
        if current >= limit {
            return None;
        }
        self.lod_costs
            .range((
                std::ops::Bound::Excluded(current),
                std::ops::Bound::Included(limit),
            ))
            .next()
            .map(|(&lod, &bytes)| (lod, bytes))
    }

    #[must_use]
    fn can_evict(&self) -> bool {
        self.current_lod.is_some()
            && self.allow_eviction
            && !self.is_pinned()
            && self.current_lod == Some(self.floor_lod)
    }

    #[must_use]
    fn to_summary(&self, asset_id: u64) -> AssetLodResidencySummary {
        AssetLodResidencySummary {
            asset_id,
            current_lod: self.current_lod,
            floor_lod: self.floor_lod,
            allow_eviction: self.allow_eviction,
            effective_pinned_lod: self.effective_pinned_lod(),
            active_pin_refs: self.active_pin_refs(),
            resident_bytes: self.resident_bytes(),
            last_access_tick: self.last_access_tick,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct BudgetActionKey {
    is_pinned: bool,
    last_access_tick: u64,
    is_eviction: bool,
    freed_bytes_desc: Reverse<u64>,
    asset_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateStep {
    Demote {
        from_lod: u8,
        to_lod: u8,
        freed_bytes: u64,
    },
    Evict {
        from_lod: u8,
        freed_bytes: u64,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ResidencyCounters {
    cache_hit_count: u64,
    cache_miss_count: u64,
    pin_acquire_count: u64,
    pin_release_count: u64,
    demotion_count: u64,
    eviction_count: u64,
    total_freed_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PinTablePieSnapshot {
    config: AssetLodResidencyBudgetConfig,
    assets: BTreeMap<u64, AssetLodResidencyRecord>,
    counters: ResidencyCounters,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetLodResidencyPinTable {
    config: AssetLodResidencyBudgetConfig,
    assets: BTreeMap<u64, AssetLodResidencyRecord>,
    counters: ResidencyCounters,
    #[serde(skip)]
    pie_snapshot: Option<PinTablePieSnapshot>,
}

impl AssetLodResidencyPinTable {
    pub fn new(config: AssetLodResidencyBudgetConfig) -> Result<Self, LodResidencyPinError> {
        let config = config.validate()?;
        Ok(Self {
            config,
            assets: BTreeMap::new(),
            counters: ResidencyCounters::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> AssetLodResidencyBudgetConfig {
        self.config
    }

    pub fn set_budget_config(
        &mut self,
        config: AssetLodResidencyBudgetConfig,
    ) -> Result<(), LodResidencyPinError> {
        self.config = config.validate()?;
        Ok(())
    }

    pub fn register_asset(
        &mut self,
        spec: LodResidencyAssetSpec,
    ) -> Result<AssetLodResidencySummary, LodResidencyPinError> {
        let asset_id = spec.asset_id;
        if self.assets.contains_key(&asset_id) {
            return Err(LodResidencyPinError::AssetAlreadyRegistered { asset_id });
        }
        if spec.levels.is_empty() {
            return Err(LodResidencyPinError::EmptyLodLevels { asset_id });
        }

        let mut lod_costs: BTreeMap<u8, u64> = BTreeMap::new();
        for level in spec.levels {
            if lod_costs.insert(level.lod, level.resident_bytes).is_some() {
                return Err(LodResidencyPinError::DuplicateLodLevel {
                    asset_id,
                    lod: level.lod,
                });
            }
        }

        let mut prev: Option<(u8, u64)> = None;
        for (&lod, &bytes) in &lod_costs {
            if let Some((finer_lod, finer_bytes)) = prev
                && finer_bytes < bytes
            {
                return Err(LodResidencyPinError::NonMonotonicLodCost {
                    asset_id,
                    finer_lod,
                    finer_bytes,
                    coarser_lod: lod,
                    coarser_bytes: bytes,
                });
            }
            prev = Some((lod, bytes));
        }

        if !lod_costs.contains_key(&spec.floor_lod) {
            return Err(LodResidencyPinError::UnknownLodLevel {
                asset_id,
                lod: spec.floor_lod,
            });
        }
        if !lod_costs.contains_key(&spec.initial_lod) {
            return Err(LodResidencyPinError::UnknownLodLevel {
                asset_id,
                lod: spec.initial_lod,
            });
        }
        if spec.initial_lod > spec.floor_lod {
            return Err(LodResidencyPinError::InitialLodBelowFloor {
                asset_id,
                initial_lod: spec.initial_lod,
                floor_lod: spec.floor_lod,
            });
        }

        let record = AssetLodResidencyRecord {
            lod_costs,
            floor_lod: spec.floor_lod,
            allow_eviction: spec.allow_eviction,
            current_lod: Some(spec.initial_lod),
            last_access_tick: spec.initial_tick,
            holder_pins: BTreeMap::new(),
        };
        let summary = record.to_summary(asset_id);
        self.assets.insert(asset_id, record);
        Ok(summary)
    }

    pub fn unregister_asset(&mut self, asset_id: u64) -> Option<AssetLodResidencySummary> {
        self.assets
            .remove(&asset_id)
            .map(|record| record.to_summary(asset_id))
    }

    pub fn pin_lod(
        &mut self,
        asset_id: u64,
        holder_id: u64,
        lod: u8,
        tick: u64,
    ) -> Result<AssetLodResidencySummary, LodResidencyPinError> {
        let Some(record) = self.assets.get_mut(&asset_id) else {
            return Err(LodResidencyPinError::AssetNotFound { asset_id });
        };
        if !record.lod_costs.contains_key(&lod) {
            return Err(LodResidencyPinError::UnknownLodLevel { asset_id, lod });
        }
        if lod > record.floor_lod {
            return Err(LodResidencyPinError::PinBelowFloor {
                asset_id,
                lod,
                floor_lod: record.floor_lod,
            });
        }

        let current_count = record
            .holder_pins
            .get(&(holder_id, lod))
            .copied()
            .unwrap_or(0);
        let next_count = current_count
            .checked_add(1)
            .ok_or(LodResidencyPinError::PinOverflow {
                asset_id,
                holder_id,
                lod,
            })?;
        record.holder_pins.insert((holder_id, lod), next_count);
        record.last_access_tick = tick;

        let needs_promote = match record.current_lod {
            None => true,
            Some(current) => current > lod,
        };
        if needs_promote {
            record.current_lod = Some(lod);
        }

        self.counters.pin_acquire_count = self.counters.pin_acquire_count.saturating_add(1);
        Ok(record.to_summary(asset_id))
    }

    pub fn unpin_lod(
        &mut self,
        asset_id: u64,
        holder_id: u64,
        lod: u8,
        tick: u64,
    ) -> Result<AssetLodResidencySummary, LodResidencyPinError> {
        let Some(record) = self.assets.get_mut(&asset_id) else {
            return Err(LodResidencyPinError::AssetNotFound { asset_id });
        };
        let Some(count) = record.holder_pins.get_mut(&(holder_id, lod)) else {
            return Err(LodResidencyPinError::PinNotFound {
                asset_id,
                holder_id,
                lod,
            });
        };
        if *count <= 1 {
            record.holder_pins.remove(&(holder_id, lod));
        } else {
            *count -= 1;
        }
        record.last_access_tick = tick;
        self.counters.pin_release_count = self.counters.pin_release_count.saturating_add(1);
        Ok(record.to_summary(asset_id))
    }

    pub fn release_holder(&mut self, holder_id: u64, tick: u64) -> u64 {
        let mut released_refs: u64 = 0;
        for record in self.assets.values_mut() {
            let mut removed_for_asset: u64 = 0;
            record.holder_pins.retain(|&(h_id, _), &mut count| {
                if h_id == holder_id {
                    removed_for_asset = removed_for_asset.saturating_add(u64::from(count));
                    false
                } else {
                    true
                }
            });
            if removed_for_asset > 0 {
                record.last_access_tick = tick;
                released_refs = released_refs.saturating_add(removed_for_asset);
            }
        }
        self.counters.pin_release_count = self
            .counters
            .pin_release_count
            .saturating_add(released_refs);
        released_refs
    }

    pub fn touch_asset(
        &mut self,
        asset_id: u64,
        tick: u64,
    ) -> Result<Option<u8>, LodResidencyPinError> {
        let Some(record) = self.assets.get_mut(&asset_id) else {
            return Err(LodResidencyPinError::AssetNotFound { asset_id });
        };
        record.last_access_tick = tick;
        if record.current_lod.is_some() {
            self.counters.cache_hit_count = self.counters.cache_hit_count.saturating_add(1);
        } else {
            self.counters.cache_miss_count = self.counters.cache_miss_count.saturating_add(1);
        }
        Ok(record.current_lod)
    }

    pub fn request_lod(
        &mut self,
        asset_id: u64,
        target_lod: u8,
        tick: u64,
    ) -> Result<LodRequestOutcome, LodResidencyPinError> {
        let Some(record) = self.assets.get_mut(&asset_id) else {
            return Err(LodResidencyPinError::AssetNotFound { asset_id });
        };
        let Some(&target_bytes) = record.lod_costs.get(&target_lod) else {
            return Err(LodResidencyPinError::UnknownLodLevel {
                asset_id,
                lod: target_lod,
            });
        };
        if target_lod > record.floor_lod {
            return Err(LodResidencyPinError::DemotionBelowFloor {
                asset_id,
                requested_lod: target_lod,
                floor_lod: record.floor_lod,
            });
        }
        if let Some(pinned_lod) = record.effective_pinned_lod()
            && target_lod > pinned_lod
        {
            return Err(LodResidencyPinError::DemotionBlockedByPin {
                asset_id,
                requested_lod: target_lod,
                effective_pinned_lod: pinned_lod,
            });
        }

        let previous_lod = record.current_lod;
        let previous_bytes = record.resident_bytes();
        record.current_lod = Some(target_lod);
        record.last_access_tick = tick;

        if previous_lod.is_some() {
            self.counters.cache_hit_count = self.counters.cache_hit_count.saturating_add(1);
        } else {
            self.counters.cache_miss_count = self.counters.cache_miss_count.saturating_add(1);
        }

        let (byte_delta_added, byte_delta_freed) = if target_bytes >= previous_bytes {
            (target_bytes.saturating_sub(previous_bytes), 0)
        } else {
            let freed = previous_bytes.saturating_sub(target_bytes);
            if previous_lod.is_some_and(|prev| target_lod > prev) {
                self.counters.demotion_count = self.counters.demotion_count.saturating_add(1);
                self.counters.total_freed_bytes =
                    self.counters.total_freed_bytes.saturating_add(freed);
            }
            (0, freed)
        };

        Ok(LodRequestOutcome {
            asset_id,
            previous_lod,
            current_lod: target_lod,
            byte_delta_added,
            byte_delta_freed,
        })
    }

    pub fn enforce_budget(&mut self, tick: u64) -> BudgetEnforcementReport {
        let bytes_before = self.total_resident_bytes();
        if bytes_before <= self.config.high_watermark_bytes {
            return BudgetEnforcementReport {
                triggered: false,
                tick,
                bytes_before,
                bytes_after: bytes_before,
                freed_bytes: 0,
                directives: Vec::new(),
                remaining_over_low_watermark: bytes_before
                    .saturating_sub(self.config.low_watermark_bytes),
                remaining_over_high_watermark: 0,
                budget_constrained_by_pins_or_floor: false,
            };
        }

        let mut current_total = bytes_before;
        let mut directives: Vec<LodResidencyDirective> = Vec::new();

        while current_total > self.config.low_watermark_bytes {
            let best_candidate = self
                .assets
                .iter()
                .filter_map(|(&asset_id, record)| {
                    let from_lod = record.current_lod?;
                    let current_bytes = record.resident_bytes();
                    if let Some((to_lod, next_bytes)) = record.next_coarser_allowed_lod() {
                        let freed_bytes = current_bytes.saturating_sub(next_bytes);
                        let key = BudgetActionKey {
                            is_pinned: record.is_pinned(),
                            last_access_tick: record.last_access_tick,
                            is_eviction: false,
                            freed_bytes_desc: Reverse(freed_bytes),
                            asset_id,
                        };
                        return Some((
                            key,
                            asset_id,
                            CandidateStep::Demote {
                                from_lod,
                                to_lod,
                                freed_bytes,
                            },
                        ));
                    }
                    if record.can_evict() {
                        let freed_bytes = current_bytes;
                        let key = BudgetActionKey {
                            is_pinned: false,
                            last_access_tick: record.last_access_tick,
                            is_eviction: true,
                            freed_bytes_desc: Reverse(freed_bytes),
                            asset_id,
                        };
                        return Some((
                            key,
                            asset_id,
                            CandidateStep::Evict {
                                from_lod,
                                freed_bytes,
                            },
                        ));
                    }
                    None
                })
                .min_by_key(|(key, _, _)| *key);

            let Some((_, chosen_id, step)) = best_candidate else {
                break;
            };

            if let Some(record) = self.assets.get_mut(&chosen_id) {
                match step {
                    CandidateStep::Demote {
                        from_lod,
                        to_lod,
                        freed_bytes,
                    } => {
                        record.current_lod = Some(to_lod);
                        self.counters.demotion_count =
                            self.counters.demotion_count.saturating_add(1);
                        self.counters.total_freed_bytes =
                            self.counters.total_freed_bytes.saturating_add(freed_bytes);
                        directives.push(LodResidencyDirective::Demote {
                            asset_id: chosen_id,
                            from_lod,
                            to_lod,
                            freed_bytes,
                            reason: LodResidencyReason::BudgetHighWatermark,
                        });
                    }
                    CandidateStep::Evict {
                        from_lod,
                        freed_bytes,
                    } => {
                        record.current_lod = None;
                        self.counters.eviction_count =
                            self.counters.eviction_count.saturating_add(1);
                        self.counters.total_freed_bytes =
                            self.counters.total_freed_bytes.saturating_add(freed_bytes);
                        directives.push(LodResidencyDirective::Evict {
                            asset_id: chosen_id,
                            from_lod,
                            freed_bytes,
                            reason: LodResidencyReason::BudgetHighWatermark,
                        });
                    }
                }
            }
            current_total = self.total_resident_bytes();
        }

        let bytes_after = current_total;
        let freed_bytes = bytes_before.saturating_sub(bytes_after);
        let remaining_over_low_watermark =
            bytes_after.saturating_sub(self.config.low_watermark_bytes);
        let remaining_over_high_watermark =
            bytes_after.saturating_sub(self.config.high_watermark_bytes);

        BudgetEnforcementReport {
            triggered: true,
            tick,
            bytes_before,
            bytes_after,
            freed_bytes,
            directives,
            remaining_over_low_watermark,
            remaining_over_high_watermark,
            budget_constrained_by_pins_or_floor: remaining_over_low_watermark > 0,
        }
    }

    #[must_use]
    pub fn total_resident_bytes(&self) -> u64 {
        self.assets.values().fold(0u64, |acc, record| {
            acc.saturating_add(record.resident_bytes())
        })
    }

    #[must_use]
    pub fn asset_summary(&self, asset_id: u64) -> Option<AssetLodResidencySummary> {
        self.assets
            .get(&asset_id)
            .map(|record| record.to_summary(asset_id))
    }

    #[must_use]
    pub fn all_asset_summaries(&self) -> Vec<AssetLodResidencySummary> {
        self.assets
            .iter()
            .map(|(&asset_id, record)| record.to_summary(asset_id))
            .collect()
    }

    #[must_use]
    pub fn pin_ref_count(&self, asset_id: u64, holder_id: u64, lod: u8) -> u32 {
        self.assets
            .get(&asset_id)
            .and_then(|record| record.holder_pins.get(&(holder_id, lod)).copied())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn stats(&self) -> AssetLodResidencyStats {
        let mut resident_asset_count = 0usize;
        let mut evicted_asset_count = 0usize;
        let mut pinned_asset_count = 0usize;
        let mut total_active_pin_refs = 0u64;
        let mut total_resident_bytes = 0u64;

        for record in self.assets.values() {
            if record.current_lod.is_some() {
                resident_asset_count += 1;
            } else {
                evicted_asset_count += 1;
            }
            let pin_refs = record.active_pin_refs();
            if pin_refs > 0 {
                pinned_asset_count += 1;
                total_active_pin_refs = total_active_pin_refs.saturating_add(pin_refs);
            }
            total_resident_bytes = total_resident_bytes.saturating_add(record.resident_bytes());
        }

        AssetLodResidencyStats {
            tracked_asset_count: self.assets.len(),
            resident_asset_count,
            evicted_asset_count,
            pinned_asset_count,
            total_active_pin_refs,
            total_resident_bytes,
            high_watermark_bytes: self.config.high_watermark_bytes,
            low_watermark_bytes: self.config.low_watermark_bytes,
            cache_hit_count: self.counters.cache_hit_count,
            cache_miss_count: self.counters.cache_miss_count,
            pin_acquire_count: self.counters.pin_acquire_count,
            pin_release_count: self.counters.pin_release_count,
            demotion_count: self.counters.demotion_count,
            eviction_count: self.counters.eviction_count,
            total_freed_bytes: self.counters.total_freed_bytes,
        }
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_LOD_RESIDENCY_PIN_TABLE_STATE_HASH_DOMAIN);
        hasher.update(&self.config.high_watermark_bytes.to_le_bytes());
        hasher.update(&self.config.low_watermark_bytes.to_le_bytes());
        hasher.update(&self.counters.cache_hit_count.to_le_bytes());
        hasher.update(&self.counters.cache_miss_count.to_le_bytes());
        hasher.update(&self.counters.pin_acquire_count.to_le_bytes());
        hasher.update(&self.counters.pin_release_count.to_le_bytes());
        hasher.update(&self.counters.demotion_count.to_le_bytes());
        hasher.update(&self.counters.eviction_count.to_le_bytes());
        hasher.update(&self.counters.total_freed_bytes.to_le_bytes());

        let asset_count = u64::try_from(self.assets.len()).unwrap_or(u64::MAX);
        hasher.update(&asset_count.to_le_bytes());
        for (&asset_id, record) in &self.assets {
            hasher.update(&asset_id.to_le_bytes());
            hasher.update(&[record.floor_lod]);
            hasher.update(&[u8::from(record.allow_eviction)]);
            match record.current_lod {
                None => {
                    hasher.update(&[0u8]);
                }
                Some(lod) => {
                    hasher.update(&[1u8]);
                    hasher.update(&[lod]);
                }
            }
            hasher.update(&record.last_access_tick.to_le_bytes());

            let level_count = u64::try_from(record.lod_costs.len()).unwrap_or(u64::MAX);
            hasher.update(&level_count.to_le_bytes());
            for (&lod, &bytes) in &record.lod_costs {
                hasher.update(&[lod]);
                hasher.update(&bytes.to_le_bytes());
            }

            let pin_count = u64::try_from(record.holder_pins.len()).unwrap_or(u64::MAX);
            hasher.update(&pin_count.to_le_bytes());
            for (&(holder_id, lod), &ref_count) in &record.holder_pins {
                hasher.update(&holder_id.to_le_bytes());
                hasher.update(&[lod]);
                hasher.update(&ref_count.to_le_bytes());
            }
        }

        *hasher.finalize().as_bytes()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        blake3::Hash::from_bytes(self.state_digest())
            .to_hex()
            .to_string()
    }

    pub fn reset_for_pie(&mut self) {
        self.assets.clear();
        self.counters = ResidencyCounters::default();
    }
}

impl PieParticipant for AssetLodResidencyPinTable {
    fn participant_name(&self) -> &'static str {
        "assets.asset_lod_residency_pin_table"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PinTablePieSnapshot {
            config: self.config,
            assets: self.assets.clone(),
            counters: self.counters.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.assets = snapshot.assets;
            self.counters = snapshot.counters;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(
        asset_id: u64,
        initial_tick: u64,
        allow_eviction: bool,
    ) -> LodResidencyAssetSpec {
        LodResidencyAssetSpec {
            asset_id,
            levels: vec![
                LodLevelByteCost {
                    lod: 0,
                    resident_bytes: 1_000,
                },
                LodLevelByteCost {
                    lod: 1,
                    resident_bytes: 400,
                },
                LodLevelByteCost {
                    lod: 2,
                    resident_bytes: 100,
                },
            ],
            initial_lod: 0,
            floor_lod: 2,
            allow_eviction,
            initial_tick,
        }
    }

    #[test]
    fn budget_config_and_spec_validation_rejects_invalid_inputs() {
        assert_eq!(
            AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
                high_watermark_bytes: 0,
                low_watermark_bytes: 0,
            }),
            Err(LodResidencyPinError::InvalidBudgetConfig {
                high_watermark_bytes: 0,
                low_watermark_bytes: 0,
            })
        );
        assert_eq!(
            AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
                high_watermark_bytes: 500,
                low_watermark_bytes: 600,
            }),
            Err(LodResidencyPinError::InvalidBudgetConfig {
                high_watermark_bytes: 500,
                low_watermark_bytes: 600,
            })
        );

        let mut table = AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
            high_watermark_bytes: 1_000,
            low_watermark_bytes: 500,
        })
        .expect("valid config");

        assert_eq!(
            table.register_asset(LodResidencyAssetSpec {
                asset_id: 1,
                levels: Vec::new(),
                initial_lod: 0,
                floor_lod: 0,
                allow_eviction: false,
                initial_tick: 0,
            }),
            Err(LodResidencyPinError::EmptyLodLevels { asset_id: 1 })
        );

        assert_eq!(
            table.register_asset(LodResidencyAssetSpec {
                asset_id: 2,
                levels: vec![
                    LodLevelByteCost {
                        lod: 0,
                        resident_bytes: 200,
                    },
                    LodLevelByteCost {
                        lod: 1,
                        resident_bytes: 300,
                    },
                ],
                initial_lod: 0,
                floor_lod: 1,
                allow_eviction: false,
                initial_tick: 0,
            }),
            Err(LodResidencyPinError::NonMonotonicLodCost {
                asset_id: 2,
                finer_lod: 0,
                finer_bytes: 200,
                coarser_lod: 1,
                coarser_bytes: 300,
            })
        );
    }

    #[test]
    fn multi_holder_pin_refcount_tracks_finest_pin_and_unpins_cleanly() {
        let mut table = AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
            high_watermark_bytes: 2_000,
            low_watermark_bytes: 1_000,
        })
        .expect("valid config");

        table
            .register_asset(sample_spec(10, 1, false))
            .expect("register");
        table.pin_lod(10, 100, 1, 2).expect("holder 100 pins lod 1");
        table
            .pin_lod(10, 100, 1, 3)
            .expect("holder 100 re-pins lod 1");
        table.pin_lod(10, 200, 0, 4).expect("holder 200 pins lod 0");

        let summary = table.asset_summary(10).expect("summary");
        assert_eq!(summary.effective_pinned_lod, Some(0));
        assert_eq!(summary.active_pin_refs, 3);
        assert_eq!(table.pin_ref_count(10, 100, 1), 2);
        assert_eq!(table.pin_ref_count(10, 200, 0), 1);

        table.unpin_lod(10, 200, 0, 5).expect("unpin holder 200");
        let summary_after = table.asset_summary(10).expect("summary");
        assert_eq!(summary_after.effective_pinned_lod, Some(1));
        assert_eq!(summary_after.active_pin_refs, 2);

        assert_eq!(table.release_holder(100, 6), 2);
        let summary_unpinned = table.asset_summary(10).expect("summary");
        assert_eq!(summary_unpinned.effective_pinned_lod, None);
        assert_eq!(summary_unpinned.active_pin_refs, 0);
    }

    #[test]
    fn pie_snapshot_and_reset_preserve_exact_digest() {
        let mut table = AssetLodResidencyPinTable::new(AssetLodResidencyBudgetConfig {
            high_watermark_bytes: 1_500,
            low_watermark_bytes: 800,
        })
        .expect("valid config");

        table
            .register_asset(sample_spec(1, 10, false))
            .expect("register 1");
        table.pin_lod(1, 7, 0, 11).expect("pin");
        let before = table.state_digest();

        table.capture_pie_snapshot();
        assert_eq!(table.state_digest(), before);

        table
            .register_asset(sample_spec(2, 12, true))
            .expect("register 2");
        let _ = table.enforce_budget(13);
        assert_ne!(table.state_digest(), before);

        table.reset_pie_state();
        assert_eq!(table.total_resident_bytes(), 0);
        assert_eq!(table.stats().tracked_asset_count, 0);

        table.restore_pie_snapshot();
        assert_eq!(table.state_digest(), before);
        assert_eq!(table.stats().tracked_asset_count, 1);
        assert_eq!(table.pin_ref_count(1, 7, 0), 1);
    }
}
