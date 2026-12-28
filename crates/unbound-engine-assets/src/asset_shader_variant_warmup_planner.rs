use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

pub const ASSET_SHADER_VARIANT_WARMUP_PLANNER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_shader_variant_warmup_planner.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShaderVariantKey(pub u64);

impl fmt::Display for ShaderVariantKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WarmupTier {
    CriticalBlocking,
    VisibleNextFrame,
    BackgroundPrefetch,
}

impl WarmupTier {
    const fn as_tag(self) -> u8 {
        match self {
            Self::CriticalBlocking => 0,
            Self::VisibleNextFrame => 1,
            Self::BackgroundPrefetch => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VariantWarmupState {
    Pending,
    InFlight,
    Warmed,
    FailedExhausted,
}

impl VariantWarmupState {
    const fn as_tag(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::InFlight => 1,
            Self::Warmed => 2,
            Self::FailedExhausted => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShaderVariantSpec {
    pub key: ShaderVariantKey,
    pub tier: WarmupTier,
    pub priority: u32,
    pub estimated_compile_us: u64,
    pub max_retries: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmupFramePlan {
    pub frame_index: u64,
    pub dispatched_keys: Vec<ShaderVariantKey>,
    pub planned_budget_us: u64,
    pub remaining_pending: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WarmupPlanError {
    InvalidConfig,
    VariantNotFound(ShaderVariantKey),
    VariantNotInFlight {
        key: ShaderVariantKey,
        state: VariantWarmupState,
    },
}

impl fmt::Display for WarmupPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "max_in_flight must be greater than zero"),
            Self::VariantNotFound(key) => write!(f, "shader variant {key} not found"),
            Self::VariantNotInFlight { key, state } => {
                write!(
                    f,
                    "shader variant {key} is not in flight (state: {state:?})"
                )
            }
        }
    }
}

impl Error for WarmupPlanError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VariantEntry {
    spec: ShaderVariantSpec,
    state: VariantWarmupState,
    failed_attempts: u16,
    cache_hit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WarmupPlannerSnapshot {
    frame_index: u64,
    total_actual_compile_us: u64,
    variants: BTreeMap<ShaderVariantKey, VariantEntry>,
    in_flight: BTreeSet<ShaderVariantKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetShaderVariantWarmupPlanner {
    default_frame_budget_us: u64,
    max_in_flight: usize,
    frame_index: u64,
    total_actual_compile_us: u64,
    variants: BTreeMap<ShaderVariantKey, VariantEntry>,
    in_flight: BTreeSet<ShaderVariantKey>,
    pie_snapshot: Option<WarmupPlannerSnapshot>,
}

impl AssetShaderVariantWarmupPlanner {
    pub fn new(
        default_frame_budget_us: u64,
        max_in_flight: usize,
    ) -> Result<Self, WarmupPlanError> {
        if max_in_flight == 0 {
            return Err(WarmupPlanError::InvalidConfig);
        }
        Ok(Self {
            default_frame_budget_us,
            max_in_flight,
            frame_index: 0,
            total_actual_compile_us: 0,
            variants: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn default_frame_budget_us(&self) -> u64 {
        self.default_frame_budget_us
    }

    #[must_use]
    pub const fn max_in_flight(&self) -> usize {
        self.max_in_flight
    }

    #[must_use]
    pub const fn frame_index(&self) -> u64 {
        self.frame_index
    }

    #[must_use]
    pub const fn total_actual_compile_us(&self) -> u64 {
        self.total_actual_compile_us
    }

    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    #[must_use]
    pub fn variant_count(&self) -> usize {
        self.variants.len()
    }

    pub fn enqueue_variant(&mut self, spec: ShaderVariantSpec) -> bool {
        if self.variants.contains_key(&spec.key) {
            return false;
        }
        let key = spec.key;
        self.variants.insert(
            key,
            VariantEntry {
                spec,
                state: VariantWarmupState::Pending,
                failed_attempts: 0,
                cache_hit: false,
            },
        );
        true
    }

    pub fn mark_cache_hit(&mut self, key: ShaderVariantKey) -> bool {
        let Some(entry) = self.variants.get_mut(&key) else {
            return false;
        };
        if entry.state == VariantWarmupState::Warmed {
            return false;
        }
        self.in_flight.remove(&key);
        entry.state = VariantWarmupState::Warmed;
        entry.cache_hit = true;
        true
    }

    pub fn plan_next_frame(&mut self, budget_override_us: Option<u64>) -> WarmupFramePlan {
        let frame_index = self.frame_index;
        self.frame_index = self.frame_index.saturating_add(1);
        let frame_budget_us = budget_override_us.unwrap_or(self.default_frame_budget_us);

        let mut candidates: Vec<(WarmupTier, Reverse<u32>, u64, ShaderVariantKey)> = self
            .variants
            .iter()
            .filter_map(|(&key, entry)| {
                if entry.state == VariantWarmupState::Pending {
                    Some((
                        entry.spec.tier,
                        Reverse(entry.spec.priority),
                        entry.spec.estimated_compile_us,
                        key,
                    ))
                } else {
                    None
                }
            })
            .collect();
        candidates.sort();

        let mut dispatched_keys = Vec::new();
        let mut planned_budget_us = 0u64;

        for (_, _, cost_us, key) in candidates {
            if self.in_flight.len() >= self.max_in_flight {
                break;
            }
            let fits_budget = planned_budget_us
                .checked_add(cost_us)
                .is_some_and(|total| total <= frame_budget_us);
            let allow_anti_starvation = dispatched_keys.is_empty() && cost_us > frame_budget_us;

            if fits_budget || allow_anti_starvation {
                planned_budget_us = planned_budget_us.saturating_add(cost_us);
                if let Some(entry) = self.variants.get_mut(&key) {
                    entry.state = VariantWarmupState::InFlight;
                }
                self.in_flight.insert(key);
                dispatched_keys.push(key);
            }
        }

        let remaining_pending = self
            .variants
            .values()
            .filter(|entry| entry.state == VariantWarmupState::Pending)
            .count();

        WarmupFramePlan {
            frame_index,
            dispatched_keys,
            planned_budget_us,
            remaining_pending,
        }
    }

    pub fn report_compile_succeeded(
        &mut self,
        key: ShaderVariantKey,
        actual_us: u64,
    ) -> Result<(), WarmupPlanError> {
        let Some(entry) = self.variants.get_mut(&key) else {
            return Err(WarmupPlanError::VariantNotFound(key));
        };
        if entry.state != VariantWarmupState::InFlight {
            return Err(WarmupPlanError::VariantNotInFlight {
                key,
                state: entry.state,
            });
        }
        entry.state = VariantWarmupState::Warmed;
        self.in_flight.remove(&key);
        self.total_actual_compile_us = self.total_actual_compile_us.saturating_add(actual_us);
        Ok(())
    }

    pub fn report_compile_failed(
        &mut self,
        key: ShaderVariantKey,
    ) -> Result<VariantWarmupState, WarmupPlanError> {
        let Some(entry) = self.variants.get_mut(&key) else {
            return Err(WarmupPlanError::VariantNotFound(key));
        };
        if entry.state != VariantWarmupState::InFlight {
            return Err(WarmupPlanError::VariantNotInFlight {
                key,
                state: entry.state,
            });
        }
        self.in_flight.remove(&key);
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        let next_state = if entry.failed_attempts > u16::from(entry.spec.max_retries) {
            VariantWarmupState::FailedExhausted
        } else {
            VariantWarmupState::Pending
        };
        entry.state = next_state;
        Ok(next_state)
    }

    #[must_use]
    pub fn variant_state(&self, key: ShaderVariantKey) -> Option<VariantWarmupState> {
        self.variants.get(&key).map(|entry| entry.state)
    }

    #[must_use]
    pub fn warmup_progress_permille(&self) -> u32 {
        let total = self.variants.len();
        if total == 0 {
            return 1000;
        }
        let warmed = self
            .variants
            .values()
            .filter(|entry| entry.state == VariantWarmupState::Warmed)
            .count();
        let permille = ((warmed as u128) * 1000) / (total as u128);
        u32::try_from(permille).unwrap_or(1000)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_SHADER_VARIANT_WARMUP_PLANNER_STATE_HASH_DOMAIN);
        hasher.update(&self.default_frame_budget_us.to_le_bytes());
        let max_in_flight = u64::try_from(self.max_in_flight).unwrap_or(u64::MAX);
        hasher.update(&max_in_flight.to_le_bytes());
        hasher.update(&self.frame_index.to_le_bytes());
        hasher.update(&self.total_actual_compile_us.to_le_bytes());

        let variant_count = u64::try_from(self.variants.len()).unwrap_or(u64::MAX);
        hasher.update(&variant_count.to_le_bytes());

        for (&key, entry) in &self.variants {
            hasher.update(&key.0.to_le_bytes());
            hasher.update(&[entry.spec.tier.as_tag()]);
            hasher.update(&entry.spec.priority.to_le_bytes());
            hasher.update(&entry.spec.estimated_compile_us.to_le_bytes());
            hasher.update(&[entry.spec.max_retries]);
            hasher.update(&[entry.state.as_tag()]);
            hasher.update(&entry.failed_attempts.to_le_bytes());
            hasher.update(&[u8::from(entry.cache_hit)]);
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.frame_index = 0;
        self.total_actual_compile_us = 0;
        self.variants.clear();
        self.in_flight.clear();
    }
}

impl PieParticipant for AssetShaderVariantWarmupPlanner {
    fn participant_name(&self) -> &'static str {
        "assets.asset_shader_variant_warmup_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(WarmupPlannerSnapshot {
            frame_index: self.frame_index,
            total_actual_compile_us: self.total_actual_compile_us,
            variants: self.variants.clone(),
            in_flight: self.in_flight.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.frame_index = snapshot.frame_index;
            self.total_actual_compile_us = snapshot.total_actual_compile_us;
            self.variants = snapshot.variants;
            self.in_flight = snapshot.in_flight;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(
        key: u64,
        tier: WarmupTier,
        priority: u32,
        estimated_compile_us: u64,
        max_retries: u8,
    ) -> ShaderVariantSpec {
        ShaderVariantSpec {
            key: ShaderVariantKey(key),
            tier,
            priority,
            estimated_compile_us,
            max_retries,
        }
    }

    #[test]
    fn invalid_config_rejects_zero_max_in_flight() {
        let err = AssetShaderVariantWarmupPlanner::new(4_000, 0).unwrap_err();
        assert_eq!(err, WarmupPlanError::InvalidConfig);
    }

    #[test]
    fn empty_planner_progress_is_1000_without_div_zero() {
        let planner = AssetShaderVariantWarmupPlanner::new(4_000, 2).expect("valid config");
        assert_eq!(planner.warmup_progress_permille(), 1000);
        assert_eq!(planner.variant_state(ShaderVariantKey(1)), None);
    }

    #[test]
    fn strict_total_ordering_and_input_order_independence() {
        let specs = vec![
            spec(10, WarmupTier::BackgroundPrefetch, 100, 500, 1),
            spec(20, WarmupTier::CriticalBlocking, 50, 1_000, 1),
            spec(30, WarmupTier::CriticalBlocking, 80, 1_500, 1),
            spec(40, WarmupTier::CriticalBlocking, 80, 1_000, 1),
            spec(5, WarmupTier::CriticalBlocking, 80, 1_000, 1),
            spec(15, WarmupTier::VisibleNextFrame, 999, 200, 1),
        ];

        let mut forward = AssetShaderVariantWarmupPlanner::new(10_000, 6).expect("valid config");
        for item in &specs {
            assert!(forward.enqueue_variant(item.clone()));
        }

        let mut reversed = AssetShaderVariantWarmupPlanner::new(10_000, 6).expect("valid config");
        for item in specs.iter().rev() {
            assert!(reversed.enqueue_variant(item.clone()));
        }

        assert_eq!(forward.state_hash(), reversed.state_hash());

        let plan_a = forward.plan_next_frame(None);
        let plan_b = reversed.plan_next_frame(None);
        assert_eq!(plan_a, plan_b);
        assert_eq!(
            plan_a.dispatched_keys,
            vec![
                ShaderVariantKey(5),
                ShaderVariantKey(40),
                ShaderVariantKey(30),
                ShaderVariantKey(20),
                ShaderVariantKey(15),
                ShaderVariantKey(10),
            ]
        );
        assert_eq!(forward.state_hash(), reversed.state_hash());
    }

    #[test]
    fn anti_starvation_dispatches_single_oversized_variant_when_empty() {
        let mut planner = AssetShaderVariantWarmupPlanner::new(2_000, 3).expect("valid config");
        assert!(planner.enqueue_variant(spec(1, WarmupTier::CriticalBlocking, 100, 9_000, 0)));
        assert!(planner.enqueue_variant(spec(2, WarmupTier::CriticalBlocking, 90, 500, 0)));

        let plan = planner.plan_next_frame(None);
        assert_eq!(plan.frame_index, 0);
        assert_eq!(plan.dispatched_keys, vec![ShaderVariantKey(1)]);
        assert_eq!(plan.planned_budget_us, 9_000);
        assert_eq!(plan.remaining_pending, 1);
        assert_eq!(
            planner.variant_state(ShaderVariantKey(1)),
            Some(VariantWarmupState::InFlight)
        );
        assert_eq!(
            planner.variant_state(ShaderVariantKey(2)),
            Some(VariantWarmupState::Pending)
        );
    }

    #[test]
    fn retry_exhaustion_and_idempotent_cache_hit() {
        let mut planner = AssetShaderVariantWarmupPlanner::new(5_000, 2).expect("valid config");
        assert!(planner.enqueue_variant(spec(1, WarmupTier::CriticalBlocking, 10, 1_000, 1)));
        assert!(planner.enqueue_variant(spec(2, WarmupTier::VisibleNextFrame, 10, 1_000, 0)));

        assert!(planner.mark_cache_hit(ShaderVariantKey(2)));
        assert!(!planner.mark_cache_hit(ShaderVariantKey(2)));
        assert!(!planner.enqueue_variant(spec(2, WarmupTier::CriticalBlocking, 99, 100, 3)));
        assert_eq!(
            planner.variant_state(ShaderVariantKey(2)),
            Some(VariantWarmupState::Warmed)
        );

        let plan0 = planner.plan_next_frame(None);
        assert_eq!(plan0.dispatched_keys, vec![ShaderVariantKey(1)]);

        let after_first_fail = planner
            .report_compile_failed(ShaderVariantKey(1))
            .expect("in flight");
        assert_eq!(after_first_fail, VariantWarmupState::Pending);

        let plan1 = planner.plan_next_frame(None);
        assert_eq!(plan1.dispatched_keys, vec![ShaderVariantKey(1)]);

        let after_second_fail = planner
            .report_compile_failed(ShaderVariantKey(1))
            .expect("in flight");
        assert_eq!(after_second_fail, VariantWarmupState::FailedExhausted);

        let plan2 = planner.plan_next_frame(None);
        assert!(plan2.dispatched_keys.is_empty());
        assert_eq!(plan2.remaining_pending, 0);
        assert_eq!(planner.warmup_progress_permille(), 500);
    }

    #[test]
    fn pie_reset_and_snapshot_roundtrip_leaves_zero_residue() {
        let mut planner = AssetShaderVariantWarmupPlanner::new(4_000, 2).expect("valid config");
        let empty_hash = planner.state_hash();

        planner.enqueue_variant(spec(1, WarmupTier::CriticalBlocking, 10, 1_000, 1));
        let pre_pie_hash = planner.state_hash();

        planner.capture_pie_snapshot();
        let _ = planner.plan_next_frame(None);
        planner
            .report_compile_succeeded(ShaderVariantKey(1), 850)
            .expect("in flight");
        assert_ne!(planner.state_hash(), pre_pie_hash);

        planner.reset_pie_state();
        assert_eq!(planner.state_hash(), empty_hash);
        assert_eq!(planner.frame_index(), 0);
        assert_eq!(planner.total_actual_compile_us(), 0);
        assert_eq!(planner.variant_count(), 0);

        planner.restore_pie_snapshot();
        assert_eq!(planner.state_hash(), pre_pie_hash);
        assert_eq!(
            planner.variant_state(ShaderVariantKey(1)),
            Some(VariantWarmupState::Pending)
        );
    }
}
