//! Deterministic headless Utility AI scorer and hysteresis action arbiter.
//!
//! All curve evaluations, aggregations, hysteresis bonuses, and cooldown gates
//! operate exclusively on fixed-point integer arithmetic (`UTILITY_SCORE_SCALE`
//! = `1_000_000` ppm) and ordered `BTreeMap` collections so results are
//! bit-for-bit identical across platforms, CPU architectures, and registration
//! orders.

use std::collections::BTreeMap;
use std::fmt;

use crate::det_hash::DeterministicHash;
use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

/// Fixed-point unit scale (`1.0 == 1_000_000` parts per million).
pub const UTILITY_SCORE_SCALE: u32 = 1_000_000;

/// Maximum allowed base priority multiplier (`10.0x == 10_000_000` ppm).
pub const MAX_PRIORITY_MULTIPLIER_PPM: u32 = 10_000_000;

/// Maximum allowed hysteresis inertia bonus (`10.0 == 10_000_000` ppm).
pub const MAX_HYSTERESIS_BONUS_PPM: u32 = 10_000_000;

/// Default hysteresis inertia bonus applied to the currently selected action (`0.05`).
pub const DEFAULT_HYSTERESIS_BONUS_PPM: u32 = 50_000;

/// Default maximum number of decision records retained in the history buffer.
pub const DEFAULT_DECISION_HISTORY_CAPACITY: usize = 64;

const UTILITY_SCORER_STATE_DOMAIN: &str = "unbound-engine-core::utility_scorer::state::v1";
const UTILITY_SCORER_DECISION_DOMAIN: &str = "unbound-engine-core::utility_scorer::decision::v1";
const UTILITY_SIGNAL_SET_DOMAIN: &str = "unbound-engine-core::utility_scorer::signals::v1";

/// Q32 fixed-point `1.0` (`2^32`).
const ONE_Q32: u128 = 1_u128 << 32;
/// Q32 fixed-point `ln(2)` (`round(ln(2) * 2^32) = 2_977_044_472`).
const LN2_Q32: u128 = 2_977_044_472;
/// Maximum exponent `t` in ppm for `exp(-t)` before underflowing below `1e-9`.
const MAX_EXP_NEG_PPM: u64 = 20_000_000;

/// Unique deterministic identifier for a candidate action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionId(u64);

impl ActionId {
    /// Creates a new `ActionId` from a raw `u64`.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl DeterministicHash for ActionId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.0);
    }
}

/// Unique deterministic identifier for a consideration within an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsiderationId(u64);

impl ConsiderationId {
    /// Creates a new `ConsiderationId` from a raw `u64`.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl DeterministicHash for ConsiderationId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.0);
    }
}

/// Unique deterministic identifier for a normalized input signal channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignalId(u64);

impl SignalId {
    /// Creates a new `SignalId` from a raw `u64`.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl DeterministicHash for SignalId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.0);
    }
}

/// Clamps a raw ppm value into `[0, UTILITY_SCORE_SCALE]`.
#[inline]
#[must_use]
pub const fn clamp_ppm(value: u32) -> u32 {
    if value > UTILITY_SCORE_SCALE {
        UTILITY_SCORE_SCALE
    } else {
        value
    }
}

/// Safely converts an `f32` in `[0.0, 1.0]` to fixed-point ppm `[0, UTILITY_SCORE_SCALE]`.
///
/// - `NaN` maps to `0`.
/// - `-Inf` or values `<= 0.0` map to `0`.
/// - `+Inf` or values `>= 1.0` map to `UTILITY_SCORE_SCALE`.
#[must_use]
pub fn sanitize_unit_f32(value: f32) -> u32 {
    if value.is_nan() || value <= 0.0 {
        return 0;
    }
    if value.is_infinite() || value >= 1.0 {
        return UTILITY_SCORE_SCALE;
    }
    sanitize_unit_f64(f64::from(value))
}

/// Safely converts an `f64` in `[0.0, 1.0]` to fixed-point ppm `[0, UTILITY_SCORE_SCALE]`.
///
/// - `NaN` maps to `0`.
/// - `-Inf` or values `<= 0.0` map to `0`.
/// - `+Inf` or values `>= 1.0` map to `UTILITY_SCORE_SCALE`.
#[must_use]
pub fn sanitize_unit_f64(value: f64) -> u32 {
    if value.is_nan() || value <= 0.0 {
        return 0;
    }
    if value.is_infinite() || value >= 1.0 {
        return UTILITY_SCORE_SCALE;
    }
    let scaled = value * f64::from(UTILITY_SCORE_SCALE);
    if !scaled.is_finite() || scaled <= 0.0 {
        return 0;
    }
    let rounded = (scaled + 0.5) as u64;
    u32::try_from(rounded.min(u64::from(UTILITY_SCORE_SCALE))).unwrap_or(UTILITY_SCORE_SCALE)
}

/// Safely normalizes an `f32` value from `[min, max]` into fixed-point ppm `[0, UTILITY_SCORE_SCALE]`.
///
/// Any non-finite `min`/`max` or degenerate range (`min >= max`) returns `0` without panicking.
/// `NaN` values map to `0`, `-Inf` maps to `0`, and `+Inf` maps to `UTILITY_SCORE_SCALE`.
#[must_use]
pub fn sanitize_range_f32(value: f32, min: f32, max: f32) -> u32 {
    if !min.is_finite() || !max.is_finite() || min >= max {
        return 0;
    }
    if value.is_nan() {
        return 0;
    }
    if value.is_infinite() {
        return if value.is_sign_positive() {
            UTILITY_SCORE_SCALE
        } else {
            0
        };
    }
    let min_f64 = f64::from(min);
    let max_f64 = f64::from(max);
    let span = max_f64 - min_f64;
    if !span.is_finite() || span <= 0.0 {
        return 0;
    }
    let normalized = (f64::from(value) - min_f64) / span;
    sanitize_unit_f64(normalized)
}

/// Normalizes an integer `i64` value from `[min, max]` into fixed-point ppm `[0, UTILITY_SCORE_SCALE]`
/// using pure `i128` arithmetic.
///
/// Degenerate ranges (`min >= max`) return `0`.
#[must_use]
pub fn sanitize_range_i64(value: i64, min: i64, max: i64) -> u32 {
    if min >= max || value <= min {
        return 0;
    }
    if value >= max {
        return UTILITY_SCORE_SCALE;
    }
    let span = i128::from(max) - i128::from(min);
    let offset = i128::from(value) - i128::from(min);
    let scaled = (offset * i128::from(UTILITY_SCORE_SCALE) + (span / 2)) / span;
    u32::try_from(scaled.clamp(0, i128::from(UTILITY_SCORE_SCALE))).unwrap_or(0)
}

/// Deterministic ordered map of normalized input signals (`[0, UTILITY_SCORE_SCALE]`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UtilitySignalSet {
    values: BTreeMap<SignalId, u32>,
}

impl UtilitySignalSet {
    /// Creates an empty signal set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            values: BTreeMap::new(),
        }
    }

    /// Inserts or updates a signal using a fixed-point ppm value (clamped to `[0, UTILITY_SCORE_SCALE]`).
    pub fn set_ppm(&mut self, signal: SignalId, value_ppm: u32) -> &mut Self {
        self.values.insert(signal, clamp_ppm(value_ppm));
        self
    }

    /// Inserts or updates a signal from an `f32` in `[0.0, 1.0]` with `NaN`/`Inf`/bounds defense.
    pub fn set_f32(&mut self, signal: SignalId, value: f32) -> &mut Self {
        self.values.insert(signal, sanitize_unit_f32(value));
        self
    }

    /// Inserts or updates a signal from an `f64` in `[0.0, 1.0]` with `NaN`/`Inf`/bounds defense.
    pub fn set_f64(&mut self, signal: SignalId, value: f64) -> &mut Self {
        self.values.insert(signal, sanitize_unit_f64(value));
        self
    }

    /// Inserts or updates a signal by normalizing an `f32` from `[min, max]`.
    pub fn set_range_f32(&mut self, signal: SignalId, value: f32, min: f32, max: f32) -> &mut Self {
        self.values
            .insert(signal, sanitize_range_f32(value, min, max));
        self
    }

    /// Inserts or updates a signal by normalizing an `i64` from `[min, max]` with pure integer math.
    pub fn set_range_i64(&mut self, signal: SignalId, value: i64, min: i64, max: i64) -> &mut Self {
        self.values
            .insert(signal, sanitize_range_i64(value, min, max));
        self
    }

    /// Returns the normalized ppm value for `signal`, defaulting to `0` if absent.
    #[must_use]
    pub fn get_ppm(&self, signal: SignalId) -> u32 {
        self.values.get(&signal).copied().unwrap_or(0)
    }

    /// Returns whether `signal` is explicitly present.
    #[must_use]
    pub fn contains(&self, signal: SignalId) -> bool {
        self.values.contains_key(&signal)
    }

    /// Removes a signal from the set.
    pub fn remove(&mut self, signal: SignalId) -> Option<u32> {
        self.values.remove(&signal)
    }

    /// Clears all signals.
    pub fn clear(&mut self) {
        self.values.clear();
    }

    /// Returns the number of stored signals.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` if no signals are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Iterates over all `(SignalId, ppm)` entries in ascending `SignalId` order.
    pub fn iter(&self) -> impl Iterator<Item = (SignalId, u32)> + '_ {
        self.values.iter().map(|(&id, &value)| (id, value))
    }

    /// Computes a domain-separated BLAKE3 digest of the signal set.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.deterministic_hash(&mut hasher);
        hasher.finalize()
    }
}

impl DeterministicHash for UtilitySignalSet {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(UTILITY_SIGNAL_SET_DOMAIN);
        hasher.write_u64(self.values.len() as u64);
        for (&signal, &value) in &self.values {
            signal.deterministic_hash(hasher);
            hasher.write_u32(value);
        }
    }
}

/// Pure fixed-point integer response curve mapping an input ppm `[0, 1_000_000]`
/// to an output utility ppm `[0, 1_000_000]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResponseCurve {
    /// Linear response: `y = clamp(slope_ppm * (x - x_offset_ppm) / SCALE + y_offset_ppm, 0, SCALE)`.
    /// When `invert` is `true`, returns `SCALE - y`.
    Linear {
        slope_ppm: i64,
        x_offset_ppm: i64,
        y_offset_ppm: i64,
        invert: bool,
    },
    /// Quadratic response: `u = clamp(x - x_offset_ppm, -SCALE, SCALE)`,
    /// `y = clamp(slope_ppm * (u * u / SCALE) / SCALE + y_offset_ppm, 0, SCALE)`.
    /// When `invert` is `true`, returns `SCALE - y`.
    Quadratic {
        slope_ppm: i64,
        x_offset_ppm: i64,
        y_offset_ppm: i64,
        invert: bool,
    },
    /// Logistic S-curve: `y = 1 / (1 + exp(-steepness * (x - midpoint)))`,
    /// computed strictly with deterministic integer Q32 range-reduced `exp`.
    /// When `invert` is `true`, returns `SCALE - y`.
    Logistic {
        steepness_ppm: u32,
        midpoint_ppm: u32,
        invert: bool,
    },
    /// Step threshold curve: returns `high_ppm` when `x >= threshold_ppm`, else `low_ppm`.
    Step {
        threshold_ppm: u32,
        low_ppm: u32,
        high_ppm: u32,
    },
}

impl ResponseCurve {
    /// Identity linear curve `y = x`.
    #[must_use]
    pub const fn linear() -> Self {
        Self::Linear {
            slope_ppm: UTILITY_SCORE_SCALE as i64,
            x_offset_ppm: 0,
            y_offset_ppm: 0,
            invert: false,
        }
    }

    /// Inverted linear curve `y = 1 - x`.
    #[must_use]
    pub const fn linear_inverted() -> Self {
        Self::Linear {
            slope_ppm: UTILITY_SCORE_SCALE as i64,
            x_offset_ppm: 0,
            y_offset_ppm: 0,
            invert: true,
        }
    }

    /// Standard quadratic ease-in curve `y = x^2` (or `1 - x^2` when `invert` is `true`).
    #[must_use]
    pub const fn quadratic(invert: bool) -> Self {
        Self::Quadratic {
            slope_ppm: UTILITY_SCORE_SCALE as i64,
            x_offset_ppm: 0,
            y_offset_ppm: 0,
            invert,
        }
    }

    /// Logistic S-curve centered at `midpoint_ppm` with steepness `steepness_ppm`
    /// (where `steepness_ppm = 10_000_000` corresponds to `k = 10.0`).
    #[must_use]
    pub const fn logistic(steepness_ppm: u32, midpoint_ppm: u32, invert: bool) -> Self {
        Self::Logistic {
            steepness_ppm,
            midpoint_ppm: clamp_ppm(midpoint_ppm),
            invert,
        }
    }

    /// Step curve returning `high_ppm` for `x >= threshold_ppm` and `low_ppm` otherwise.
    #[must_use]
    pub const fn step(threshold_ppm: u32, low_ppm: u32, high_ppm: u32) -> Self {
        Self::Step {
            threshold_ppm: clamp_ppm(threshold_ppm),
            low_ppm: clamp_ppm(low_ppm),
            high_ppm: clamp_ppm(high_ppm),
        }
    }

    /// Evaluates the response curve for a fixed-point ppm input (clamped to `[0, UTILITY_SCORE_SCALE]`).
    #[must_use]
    pub fn evaluate_ppm(self, input_ppm: u32) -> u32 {
        let x = i128::from(clamp_ppm(input_ppm));
        let scale = i128::from(UTILITY_SCORE_SCALE);

        match self {
            Self::Linear {
                slope_ppm,
                x_offset_ppm,
                y_offset_ppm,
                invert,
            } => {
                let dx = x.saturating_sub(i128::from(x_offset_ppm));
                let scaled = i128::from(slope_ppm).saturating_mul(dx) / scale;
                let raw = scaled.saturating_add(i128::from(y_offset_ppm));
                let clamped = u32::try_from(raw.clamp(0, scale)).unwrap_or(0);
                if invert {
                    UTILITY_SCORE_SCALE - clamped
                } else {
                    clamped
                }
            }
            Self::Quadratic {
                slope_ppm,
                x_offset_ppm,
                y_offset_ppm,
                invert,
            } => {
                let dx = x
                    .saturating_sub(i128::from(x_offset_ppm))
                    .clamp(-scale, scale);
                let sq = (dx * dx) / scale;
                let scaled = i128::from(slope_ppm).saturating_mul(sq) / scale;
                let raw = scaled.saturating_add(i128::from(y_offset_ppm));
                let clamped = u32::try_from(raw.clamp(0, scale)).unwrap_or(0);
                if invert {
                    UTILITY_SCORE_SCALE - clamped
                } else {
                    clamped
                }
            }
            Self::Logistic {
                steepness_ppm,
                midpoint_ppm,
                invert,
            } => {
                let mid = i128::from(clamp_ppm(midpoint_ppm));
                let diff = x - mid;
                let abs_diff = diff.unsigned_abs();
                let z_ppm_u128 =
                    (u128::from(steepness_ppm) * abs_diff) / u128::from(UTILITY_SCORE_SCALE);
                let z_ppm = u64::try_from(z_ppm_u128.min(u128::from(MAX_EXP_NEG_PPM)))
                    .unwrap_or(MAX_EXP_NEG_PPM);
                let exp_neg = exp_neg_ppm(z_ppm);
                let denom = u128::from(UTILITY_SCORE_SCALE) + u128::from(exp_neg);
                let numer = if diff >= 0 {
                    u128::from(UTILITY_SCORE_SCALE) * u128::from(UTILITY_SCORE_SCALE)
                } else {
                    u128::from(exp_neg) * u128::from(UTILITY_SCORE_SCALE)
                };
                let y = u32::try_from(
                    ((numer + (denom / 2)) / denom).min(u128::from(UTILITY_SCORE_SCALE)),
                )
                .unwrap_or(UTILITY_SCORE_SCALE);
                if invert { UTILITY_SCORE_SCALE - y } else { y }
            }
            Self::Step {
                threshold_ppm,
                low_ppm,
                high_ppm,
            } => {
                if clamp_ppm(input_ppm) >= clamp_ppm(threshold_ppm) {
                    clamp_ppm(high_ppm)
                } else {
                    clamp_ppm(low_ppm)
                }
            }
        }
    }

    /// Evaluates the response curve for a raw `f32` input with `NaN`/`Inf`/bounds defense.
    #[must_use]
    pub fn evaluate_f32(self, input: f32) -> u32 {
        self.evaluate_ppm(sanitize_unit_f32(input))
    }

    /// Evaluates the response curve for a raw `f64` input with `NaN`/`Inf`/bounds defense.
    #[must_use]
    pub fn evaluate_f64(self, input: f64) -> u32 {
        self.evaluate_ppm(sanitize_unit_f64(input))
    }
}

impl DeterministicHash for ResponseCurve {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Linear {
                slope_ppm,
                x_offset_ppm,
                y_offset_ppm,
                invert,
            } => {
                hasher.write_u32(1);
                hasher.write_i64(slope_ppm);
                hasher.write_i64(x_offset_ppm);
                hasher.write_i64(y_offset_ppm);
                hasher.write_bool(invert);
            }
            Self::Quadratic {
                slope_ppm,
                x_offset_ppm,
                y_offset_ppm,
                invert,
            } => {
                hasher.write_u32(2);
                hasher.write_i64(slope_ppm);
                hasher.write_i64(x_offset_ppm);
                hasher.write_i64(y_offset_ppm);
                hasher.write_bool(invert);
            }
            Self::Logistic {
                steepness_ppm,
                midpoint_ppm,
                invert,
            } => {
                hasher.write_u32(3);
                hasher.write_u32(steepness_ppm);
                hasher.write_u32(midpoint_ppm);
                hasher.write_bool(invert);
            }
            Self::Step {
                threshold_ppm,
                low_ppm,
                high_ppm,
            } => {
                hasher.write_u32(4);
                hasher.write_u32(threshold_ppm);
                hasher.write_u32(low_ppm);
                hasher.write_u32(high_ppm);
            }
        }
    }
}

/// Strategy for combining multiple consideration scores of an action.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScoreAggregation {
    /// Weighted geometric mean: `(prod_i s_i^{w_i}) ^ (1 / sum_i w_i)`.
    /// Prevents score dilution as consideration count grows while preserving zero-veto semantics.
    #[default]
    GeometricMean,
    /// Weighted multiplicative product: `prod_i (1 - w_i + w_i * s_i)`.
    /// Each full-weight (`1_000_000` ppm) consideration multiplies directly; zero weight yields `1.0`.
    WeightedProduct,
}

impl DeterministicHash for ScoreAggregation {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        let tag: u32 = match *self {
            Self::GeometricMean => 1,
            Self::WeightedProduct => 2,
        };
        hasher.write_u32(tag);
    }
}

/// Controls when an action's logical-tick cooldown begins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CooldownTrigger {
    /// Starts cooldown whenever the action is selected on a tick.
    #[default]
    OnSelect,
    /// Starts cooldown only when the arbiter switches away from this action to another action (or `None`).
    OnDeselect,
}

impl DeterministicHash for CooldownTrigger {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        let tag: u32 = match *self {
            Self::OnSelect => 1,
            Self::OnDeselect => 2,
        };
        hasher.write_u32(tag);
    }
}

/// Specification of a single scoring consideration bound to a signal channel and response curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsiderationSpec {
    pub id: ConsiderationId,
    pub signal: SignalId,
    pub curve: ResponseCurve,
    pub weight_ppm: u32,
}

impl ConsiderationSpec {
    /// Creates a consideration with full weight (`UTILITY_SCORE_SCALE`).
    #[must_use]
    pub const fn new(id: ConsiderationId, signal: SignalId, curve: ResponseCurve) -> Self {
        Self {
            id,
            signal,
            curve,
            weight_ppm: UTILITY_SCORE_SCALE,
        }
    }

    /// Sets a custom weight in ppm (`0..=UTILITY_SCORE_SCALE`).
    #[must_use]
    pub const fn with_weight_ppm(mut self, weight_ppm: u32) -> Self {
        self.weight_ppm = weight_ppm;
        self
    }
}

impl DeterministicHash for ConsiderationSpec {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.id.deterministic_hash(hasher);
        self.signal.deterministic_hash(hasher);
        self.curve.deterministic_hash(hasher);
        hasher.write_u32(self.weight_ppm);
    }
}

/// Specification of a candidate action registered in a [`UtilityScorer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtilityActionSpec {
    pub id: ActionId,
    pub base_priority_ppm: u32,
    pub aggregation: ScoreAggregation,
    pub cooldown_ticks: u64,
    pub cooldown_trigger: CooldownTrigger,
    pub hysteresis_bonus_ppm: Option<u32>,
    pub min_score_ppm: u32,
    considerations: BTreeMap<ConsiderationId, ConsiderationSpec>,
}

impl UtilityActionSpec {
    /// Creates a candidate action with default priority (`1.0x`), geometric mean aggregation,
    /// zero cooldown, and inherited scorer hysteresis.
    #[must_use]
    pub const fn new(id: ActionId) -> Self {
        Self {
            id,
            base_priority_ppm: UTILITY_SCORE_SCALE,
            aggregation: ScoreAggregation::GeometricMean,
            cooldown_ticks: 0,
            cooldown_trigger: CooldownTrigger::OnSelect,
            hysteresis_bonus_ppm: None,
            min_score_ppm: 0,
            considerations: BTreeMap::new(),
        }
    }

    /// Sets the base priority multiplier in ppm (`0..=MAX_PRIORITY_MULTIPLIER_PPM`).
    #[must_use]
    pub const fn with_base_priority_ppm(mut self, base_priority_ppm: u32) -> Self {
        self.base_priority_ppm = base_priority_ppm;
        self
    }

    /// Sets the consideration aggregation strategy.
    #[must_use]
    pub const fn with_aggregation(mut self, aggregation: ScoreAggregation) -> Self {
        self.aggregation = aggregation;
        self
    }

    /// Sets the cooldown duration in logical ticks.
    #[must_use]
    pub const fn with_cooldown_ticks(mut self, cooldown_ticks: u64) -> Self {
        self.cooldown_ticks = cooldown_ticks;
        self
    }

    /// Sets when the cooldown is triggered.
    #[must_use]
    pub const fn with_cooldown_trigger(mut self, cooldown_trigger: CooldownTrigger) -> Self {
        self.cooldown_trigger = cooldown_trigger;
        self
    }

    /// Overrides the scorer-level hysteresis bonus for this action.
    #[must_use]
    pub const fn with_hysteresis_bonus_ppm(mut self, hysteresis_bonus_ppm: u32) -> Self {
        self.hysteresis_bonus_ppm = Some(hysteresis_bonus_ppm);
        self
    }

    /// Sets the minimum effective score required for this action to be eligible.
    #[must_use]
    pub const fn with_min_score_ppm(mut self, min_score_ppm: u32) -> Self {
        self.min_score_ppm = min_score_ppm;
        self
    }

    /// Adds a consideration to this action spec, returning an error on duplicate ID or invalid weight.
    pub fn add_consideration(
        &mut self,
        spec: ConsiderationSpec,
    ) -> Result<&mut Self, UtilityScorerError> {
        if spec.weight_ppm > UTILITY_SCORE_SCALE {
            return Err(UtilityScorerError::InvalidWeightPpm {
                value: spec.weight_ppm,
                max: UTILITY_SCORE_SCALE,
            });
        }
        if self.considerations.contains_key(&spec.id) {
            return Err(UtilityScorerError::DuplicateConsideration {
                action: self.id,
                consideration: spec.id,
            });
        }
        self.considerations.insert(spec.id, spec);
        Ok(self)
    }

    /// Returns the ordered map of considerations for this action.
    #[must_use]
    pub const fn considerations(&self) -> &BTreeMap<ConsiderationId, ConsiderationSpec> {
        &self.considerations
    }
}

impl DeterministicHash for UtilityActionSpec {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.id.deterministic_hash(hasher);
        hasher.write_u32(self.base_priority_ppm);
        self.aggregation.deterministic_hash(hasher);
        hasher.write_u64(self.cooldown_ticks);
        self.cooldown_trigger.deterministic_hash(hasher);
        self.hysteresis_bonus_ppm.deterministic_hash(hasher);
        hasher.write_u32(self.min_score_ppm);
        self.considerations.deterministic_hash(hasher);
    }
}

/// Configuration for [`UtilityScorer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilityScorerConfig {
    /// Default hysteresis inertia bonus added to the currently active action (`0..=MAX_HYSTERESIS_BONUS_PPM`).
    pub default_hysteresis_bonus_ppm: u32,
    /// Maximum number of recent decision records retained in memory.
    pub history_capacity: usize,
}

impl Default for UtilityScorerConfig {
    fn default() -> Self {
        Self {
            default_hysteresis_bonus_ppm: DEFAULT_HYSTERESIS_BONUS_PPM,
            history_capacity: DEFAULT_DECISION_HISTORY_CAPACITY,
        }
    }
}

impl DeterministicHash for UtilityScorerConfig {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.default_hysteresis_bonus_ppm);
        hasher.write_u64(self.history_capacity as u64);
    }
}

/// Errors returned by [`UtilityScorer`] registration and evaluation APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtilityScorerError {
    DuplicateAction(ActionId),
    UnknownAction(ActionId),
    DuplicateConsideration {
        action: ActionId,
        consideration: ConsiderationId,
    },
    InvalidPriorityPpm {
        value: u32,
        max: u32,
    },
    InvalidWeightPpm {
        value: u32,
        max: u32,
    },
    InvalidHysteresisPpm {
        value: u32,
        max: u32,
    },
    NonMonotonicTick {
        current: u64,
        provided: u64,
    },
}

impl fmt::Display for UtilityScorerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DuplicateAction(id) => write!(f, "duplicate action id {}", id.raw()),
            Self::UnknownAction(id) => write!(f, "unknown action id {}", id.raw()),
            Self::DuplicateConsideration {
                action,
                consideration,
            } => write!(
                f,
                "duplicate consideration id {} on action {}",
                consideration.raw(),
                action.raw()
            ),
            Self::InvalidPriorityPpm { value, max } => {
                write!(f, "invalid base priority ppm {value} (max {max})")
            }
            Self::InvalidWeightPpm { value, max } => {
                write!(f, "invalid consideration weight ppm {value} (max {max})")
            }
            Self::InvalidHysteresisPpm { value, max } => {
                write!(f, "invalid hysteresis bonus ppm {value} (max {max})")
            }
            Self::NonMonotonicTick { current, provided } => {
                write!(
                    f,
                    "non-monotonic evaluation tick {provided} (current tick is {current})"
                )
            }
        }
    }
}

impl std::error::Error for UtilityScorerError {}

/// Per-action scoring breakdown produced on a single arbitration tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionEvaluation {
    pub action_id: ActionId,
    pub raw_score_ppm: u32,
    pub hysteresis_applied_ppm: u32,
    pub effective_score_ppm: u64,
    pub cooldown_remaining_ticks: u64,
    pub eligible: bool,
}

impl DeterministicHash for ActionEvaluation {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.action_id.deterministic_hash(hasher);
        hasher.write_u32(self.raw_score_ppm);
        hasher.write_u32(self.hysteresis_applied_ppm);
        hasher.write_u64(self.effective_score_ppm);
        hasher.write_u64(self.cooldown_remaining_ticks);
        hasher.write_bool(self.eligible);
    }
}

/// Compact historical summary of a single arbitration tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilityDecisionRecord {
    pub tick: u64,
    pub selected: Option<ActionId>,
    pub winning_score_ppm: u64,
    pub switched: bool,
    pub decision_hash: [u8; 32],
}

impl DeterministicHash for UtilityDecisionRecord {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        self.selected.deterministic_hash(hasher);
        hasher.write_u64(self.winning_score_ppm);
        hasher.write_bool(self.switched);
        hasher.write_bytes(&self.decision_hash);
    }
}

/// Full outcome of a single utility arbitration tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtilityDecision {
    pub tick: u64,
    pub selected: Option<ActionId>,
    pub previous: Option<ActionId>,
    pub switched: bool,
    pub winning_score_ppm: u64,
    pub evaluations: Vec<ActionEvaluation>,
    pub decision_hash: [u8; 32],
}

impl UtilityDecision {
    /// Returns the 64-character lowercase hex representation of `decision_hash`.
    #[must_use]
    pub fn decision_hash_hex(&self) -> String {
        hash_to_hex(&self.decision_hash)
    }
}

impl DeterministicHash for UtilityDecision {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(UTILITY_SCORER_DECISION_DOMAIN);
        hasher.write_u64(self.tick);
        self.selected.deterministic_hash(hasher);
        self.previous.deterministic_hash(hasher);
        hasher.write_bool(self.switched);
        hasher.write_u64(self.winning_score_ppm);
        self.evaluations.deterministic_hash(hasher);
        hasher.write_bytes(&self.decision_hash);
    }
}

#[derive(Debug, Clone)]
struct UtilityScorerPieSnapshot {
    config: UtilityScorerConfig,
    actions: BTreeMap<ActionId, UtilityActionSpec>,
    current_tick: u64,
    current_action: Option<ActionId>,
    cooldowns_until_tick: BTreeMap<ActionId, u64>,
    decision_history: Vec<UtilityDecisionRecord>,
    last_decision_hash: [u8; 32],
    evaluation_count: u64,
}

/// Deterministic Utility AI scorer and hysteresis action arbiter.
#[derive(Debug, Clone)]
pub struct UtilityScorer {
    config: UtilityScorerConfig,
    actions: BTreeMap<ActionId, UtilityActionSpec>,
    current_tick: u64,
    current_action: Option<ActionId>,
    cooldowns_until_tick: BTreeMap<ActionId, u64>,
    decision_history: Vec<UtilityDecisionRecord>,
    last_decision_hash: [u8; 32],
    evaluation_count: u64,
    pie_snapshot: Option<UtilityScorerPieSnapshot>,
}

impl Default for UtilityScorer {
    fn default() -> Self {
        Self::new()
    }
}

impl UtilityScorer {
    /// Creates a new `UtilityScorer` with default configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            config: UtilityScorerConfig {
                default_hysteresis_bonus_ppm: DEFAULT_HYSTERESIS_BONUS_PPM,
                history_capacity: DEFAULT_DECISION_HISTORY_CAPACITY,
            },
            actions: BTreeMap::new(),
            current_tick: 0,
            current_action: None,
            cooldowns_until_tick: BTreeMap::new(),
            decision_history: Vec::new(),
            last_decision_hash: [0; 32],
            evaluation_count: 0,
            pie_snapshot: None,
        }
    }

    /// Creates a new `UtilityScorer` with validated custom configuration.
    pub fn with_config(config: UtilityScorerConfig) -> Result<Self, UtilityScorerError> {
        if config.default_hysteresis_bonus_ppm > MAX_HYSTERESIS_BONUS_PPM {
            return Err(UtilityScorerError::InvalidHysteresisPpm {
                value: config.default_hysteresis_bonus_ppm,
                max: MAX_HYSTERESIS_BONUS_PPM,
            });
        }
        Ok(Self {
            config,
            actions: BTreeMap::new(),
            current_tick: 0,
            current_action: None,
            cooldowns_until_tick: BTreeMap::new(),
            decision_history: Vec::new(),
            last_decision_hash: [0; 32],
            evaluation_count: 0,
            pie_snapshot: None,
        })
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> UtilityScorerConfig {
        self.config
    }

    /// Returns the current logical tick.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Returns the currently selected action, if any.
    #[must_use]
    pub const fn current_action(&self) -> Option<ActionId> {
        self.current_action
    }

    /// Returns the total number of evaluations executed.
    #[must_use]
    pub const fn evaluation_count(&self) -> u64 {
        self.evaluation_count
    }

    /// Returns the BLAKE3 digest of the most recent decision (`[0; 32]` before any evaluation).
    #[must_use]
    pub const fn last_decision_hash(&self) -> [u8; 32] {
        self.last_decision_hash
    }

    /// Returns the bounded decision history in chronological order.
    #[must_use]
    pub fn decision_history(&self) -> &[UtilityDecisionRecord] {
        &self.decision_history
    }

    /// Returns the number of registered actions.
    #[must_use]
    pub fn action_count(&self) -> usize {
        self.actions.len()
    }

    /// Returns a reference to a registered action specification.
    #[must_use]
    pub fn action(&self, id: ActionId) -> Option<&UtilityActionSpec> {
        self.actions.get(&id)
    }

    /// Registers a candidate action specification.
    pub fn register_action(&mut self, spec: UtilityActionSpec) -> Result<(), UtilityScorerError> {
        validate_action_spec(&spec)?;
        if self.actions.contains_key(&spec.id) {
            return Err(UtilityScorerError::DuplicateAction(spec.id));
        }
        self.actions.insert(spec.id, spec);
        Ok(())
    }

    /// Adds a consideration to an already registered action.
    pub fn add_consideration(
        &mut self,
        action_id: ActionId,
        spec: ConsiderationSpec,
    ) -> Result<(), UtilityScorerError> {
        let action = self
            .actions
            .get_mut(&action_id)
            .ok_or(UtilityScorerError::UnknownAction(action_id))?;
        action.add_consideration(spec)?;
        Ok(())
    }

    /// Removes a registered action and clears any associated cooldown/selection state.
    pub fn remove_action(&mut self, action_id: ActionId) -> Option<UtilityActionSpec> {
        self.cooldowns_until_tick.remove(&action_id);
        if self.current_action == Some(action_id) {
            self.current_action = None;
        }
        self.actions.remove(&action_id)
    }

    /// Manually puts a registered action on cooldown for `duration_ticks` starting from `current_tick`.
    pub fn trigger_cooldown(
        &mut self,
        action_id: ActionId,
        duration_ticks: u64,
    ) -> Result<(), UtilityScorerError> {
        if !self.actions.contains_key(&action_id) {
            return Err(UtilityScorerError::UnknownAction(action_id));
        }
        if duration_ticks == 0 {
            self.cooldowns_until_tick.remove(&action_id);
        } else {
            let expiry = self.current_tick.saturating_add(duration_ticks);
            self.cooldowns_until_tick.insert(action_id, expiry);
        }
        Ok(())
    }

    /// Returns the remaining cooldown ticks for `action_id` at `at_tick`.
    #[must_use]
    pub fn cooldown_remaining_at(&self, action_id: ActionId, at_tick: u64) -> u64 {
        self.cooldowns_until_tick
            .get(&action_id)
            .copied()
            .map_or(0, |expiry| expiry.saturating_sub(at_tick))
    }

    /// Returns the remaining cooldown ticks for `action_id` at `self.current_tick()`.
    #[must_use]
    pub fn cooldown_remaining(&self, action_id: ActionId) -> u64 {
        self.cooldown_remaining_at(action_id, self.current_tick)
    }

    /// Advances the internal logical tick by 1 and evaluates all actions against `signals`.
    pub fn step(&mut self, signals: &UtilitySignalSet) -> UtilityDecision {
        let next_tick = self.current_tick.saturating_add(1);
        self.evaluate_internal(next_tick, signals)
    }

    /// Evaluates all registered actions at an explicit monotonic logical `tick`.
    pub fn evaluate_at_tick(
        &mut self,
        tick: u64,
        signals: &UtilitySignalSet,
    ) -> Result<UtilityDecision, UtilityScorerError> {
        if tick < self.current_tick {
            return Err(UtilityScorerError::NonMonotonicTick {
                current: self.current_tick,
                provided: tick,
            });
        }
        Ok(self.evaluate_internal(tick, signals))
    }

    /// Resets runtime arbitration state (tick, selected action, cooldowns, history) while keeping registered actions.
    pub fn reset_runtime_state(&mut self) {
        self.current_tick = 0;
        self.current_action = None;
        self.cooldowns_until_tick.clear();
        self.decision_history.clear();
        self.last_decision_hash = [0; 32];
        self.evaluation_count = 0;
    }

    /// Computes a domain-separated BLAKE3 digest of the full scorer configuration, actions, and runtime state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.deterministic_hash(&mut hasher);
        hasher.finalize()
    }

    /// Returns the 64-character lowercase hex digest of `state_hash()`.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn evaluate_internal(&mut self, tick: u64, signals: &UtilitySignalSet) -> UtilityDecision {
        self.current_tick = tick;
        self.cooldowns_until_tick.retain(|_, expiry| *expiry > tick);

        let previous = self.current_action;
        let mut evaluations = Vec::with_capacity(self.actions.len());
        let mut best: Option<(ActionId, u64)> = None;

        for (&action_id, spec) in &self.actions {
            let cooldown_remaining_ticks = self.cooldown_remaining_at(action_id, tick);
            let aggregated_ppm = evaluate_action_considerations(spec, signals);
            let raw_score_ppm = scale_by_priority(aggregated_ppm, spec.base_priority_ppm);

            let is_incumbent = previous == Some(action_id);
            let hysteresis_applied_ppm = if is_incumbent && cooldown_remaining_ticks == 0 {
                spec.hysteresis_bonus_ppm
                    .unwrap_or(self.config.default_hysteresis_bonus_ppm)
            } else {
                0
            };

            let effective_score_ppm =
                u64::from(raw_score_ppm).saturating_add(u64::from(hysteresis_applied_ppm));
            let eligible = cooldown_remaining_ticks == 0
                && effective_score_ppm >= u64::from(spec.min_score_ppm);

            if eligible {
                // `BTreeMap` iteration guarantees strictly ascending `ActionId` order,
                // so strict `>` enforces ascending `ActionId` tie-breaking.
                let replace = match best {
                    None => true,
                    Some((_, best_score)) => effective_score_ppm > best_score,
                };
                if replace {
                    best = Some((action_id, effective_score_ppm));
                }
            }

            evaluations.push(ActionEvaluation {
                action_id,
                raw_score_ppm,
                hysteresis_applied_ppm,
                effective_score_ppm,
                cooldown_remaining_ticks,
                eligible,
            });
        }

        let (selected, winning_score_ppm) = match best {
            Some((id, score)) => (Some(id), score),
            None => (None, 0),
        };
        let switched = selected != previous;

        // Apply cooldowns deterministically based on each action's trigger policy.
        if switched
            && let Some(prev_id) = previous
            && let Some(prev_spec) = self.actions.get(&prev_id)
            && prev_spec.cooldown_trigger == CooldownTrigger::OnDeselect
            && prev_spec.cooldown_ticks > 0
        {
            let expiry = tick.saturating_add(prev_spec.cooldown_ticks);
            self.cooldowns_until_tick.insert(prev_id, expiry);
        }

        if let Some(sel_id) = selected
            && let Some(sel_spec) = self.actions.get(&sel_id)
            && sel_spec.cooldown_trigger == CooldownTrigger::OnSelect
            && sel_spec.cooldown_ticks > 0
        {
            let expiry = tick.saturating_add(sel_spec.cooldown_ticks);
            self.cooldowns_until_tick.insert(sel_id, expiry);
        }

        self.current_action = selected;
        self.evaluation_count = self.evaluation_count.saturating_add(1);

        let decision_hash = compute_decision_hash(
            tick,
            selected,
            previous,
            switched,
            winning_score_ppm,
            &evaluations,
        );
        self.last_decision_hash = decision_hash;

        if self.config.history_capacity > 0 {
            if self.decision_history.len() >= self.config.history_capacity {
                let overflow = self
                    .decision_history
                    .len()
                    .saturating_sub(self.config.history_capacity)
                    .saturating_add(1);
                self.decision_history.drain(0..overflow);
            }
            self.decision_history.push(UtilityDecisionRecord {
                tick,
                selected,
                winning_score_ppm,
                switched,
                decision_hash,
            });
        }

        UtilityDecision {
            tick,
            selected,
            previous,
            switched,
            winning_score_ppm,
            evaluations,
            decision_hash,
        }
    }
}

impl DeterministicHash for UtilityScorer {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(UTILITY_SCORER_STATE_DOMAIN);
        self.config.deterministic_hash(hasher);
        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.evaluation_count);
        self.current_action.deterministic_hash(hasher);
        hasher.write_bytes(&self.last_decision_hash);
        self.actions.deterministic_hash(hasher);
        self.cooldowns_until_tick.deterministic_hash(hasher);
        self.decision_history.deterministic_hash(hasher);
    }
}

impl PieParticipant for UtilityScorer {
    fn participant_name(&self) -> &'static str {
        "utility_scorer"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(UtilityScorerPieSnapshot {
            config: self.config,
            actions: self.actions.clone(),
            current_tick: self.current_tick,
            current_action: self.current_action,
            cooldowns_until_tick: self.cooldowns_until_tick.clone(),
            decision_history: self.decision_history.clone(),
            last_decision_hash: self.last_decision_hash,
            evaluation_count: self.evaluation_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.actions = saved.actions;
            self.current_tick = saved.current_tick;
            self.current_action = saved.current_action;
            self.cooldowns_until_tick = saved.cooldowns_until_tick;
            self.decision_history = saved.decision_history;
            self.last_decision_hash = saved.last_decision_hash;
            self.evaluation_count = saved.evaluation_count;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_action_spec(spec: &UtilityActionSpec) -> Result<(), UtilityScorerError> {
    if spec.base_priority_ppm > MAX_PRIORITY_MULTIPLIER_PPM {
        return Err(UtilityScorerError::InvalidPriorityPpm {
            value: spec.base_priority_ppm,
            max: MAX_PRIORITY_MULTIPLIER_PPM,
        });
    }
    if let Some(hysteresis) = spec.hysteresis_bonus_ppm
        && hysteresis > MAX_HYSTERESIS_BONUS_PPM
    {
        return Err(UtilityScorerError::InvalidHysteresisPpm {
            value: hysteresis,
            max: MAX_HYSTERESIS_BONUS_PPM,
        });
    }
    for consideration in spec.considerations.values() {
        if consideration.weight_ppm > UTILITY_SCORE_SCALE {
            return Err(UtilityScorerError::InvalidWeightPpm {
                value: consideration.weight_ppm,
                max: UTILITY_SCORE_SCALE,
            });
        }
    }
    Ok(())
}

fn compute_decision_hash(
    tick: u64,
    selected: Option<ActionId>,
    previous: Option<ActionId>,
    switched: bool,
    winning_score_ppm: u64,
    evaluations: &[ActionEvaluation],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(UTILITY_SCORER_DECISION_DOMAIN);
    hasher.write_u64(tick);
    selected.deterministic_hash(&mut hasher);
    previous.deterministic_hash(&mut hasher);
    hasher.write_bool(switched);
    hasher.write_u64(winning_score_ppm);
    evaluations.deterministic_hash(&mut hasher);
    hasher.finalize()
}

#[inline]
fn scale_by_priority(score_ppm: u32, priority_ppm: u32) -> u32 {
    let scale = u128::from(UTILITY_SCORE_SCALE);
    let scaled = (u128::from(score_ppm) * u128::from(priority_ppm) + (scale / 2)) / scale;
    u32::try_from(scaled.min(u128::from(MAX_PRIORITY_MULTIPLIER_PPM)))
        .unwrap_or(MAX_PRIORITY_MULTIPLIER_PPM)
}

fn evaluate_action_considerations(spec: &UtilityActionSpec, signals: &UtilitySignalSet) -> u32 {
    if spec.considerations.is_empty() {
        return UTILITY_SCORE_SCALE;
    }

    match spec.aggregation {
        ScoreAggregation::WeightedProduct => {
            let scale = u128::from(UTILITY_SCORE_SCALE);
            let mut acc = scale;
            for consideration in spec.considerations.values() {
                if consideration.weight_ppm == 0 {
                    continue;
                }
                let signal_ppm = signals.get_ppm(consideration.signal);
                let score_ppm = consideration.curve.evaluate_ppm(signal_ppm);
                let weight = u128::from(clamp_ppm(consideration.weight_ppm));
                // Modulate factor: `1 - w + w * s` in fixed-point ppm.
                let factor =
                    scale - weight + (weight * u128::from(score_ppm) + (scale / 2)) / scale;
                acc = (acc * factor + (scale / 2)) / scale;
                if acc == 0 {
                    return 0;
                }
            }
            u32::try_from(acc.min(scale)).unwrap_or(UTILITY_SCORE_SCALE)
        }
        ScoreAggregation::GeometricMean => {
            let mut weighted_neg_ln_sum: u128 = 0;
            let mut weight_sum: u128 = 0;
            let mut first_score: Option<u32> = None;
            let mut all_equal = true;

            for consideration in spec.considerations.values() {
                let w = u128::from(clamp_ppm(consideration.weight_ppm));
                if w == 0 {
                    continue;
                }
                let signal_ppm = signals.get_ppm(consideration.signal);
                let score_ppm = consideration.curve.evaluate_ppm(signal_ppm);
                if score_ppm == 0 {
                    return 0;
                }
                match first_score {
                    None => first_score = Some(score_ppm),
                    Some(prev) if prev != score_ppm => all_equal = false,
                    _ => {}
                }
                let neg_ln_q32 = neg_ln_unit_ppm_q32(score_ppm);
                weighted_neg_ln_sum =
                    weighted_neg_ln_sum.saturating_add(w.saturating_mul(neg_ln_q32));
                weight_sum = weight_sum.saturating_add(w);
            }

            if weight_sum == 0 {
                return UTILITY_SCORE_SCALE;
            }
            if all_equal && let Some(uniform) = first_score {
                return uniform;
            }

            let avg_neg_ln_q32 = (weighted_neg_ln_sum + (weight_sum / 2)) / weight_sum;
            exp_neg_q32_to_ppm(avg_neg_ln_q32)
        }
    }
}

/// Computes `exp(-t)` in ppm (`[0, 1_000_000]`) for `t_ppm >= 0` using pure integer Q32 math.
fn exp_neg_ppm(t_ppm: u64) -> u32 {
    if t_ppm == 0 {
        return UTILITY_SCORE_SCALE;
    }
    if t_ppm >= MAX_EXP_NEG_PPM {
        return 0;
    }
    let t_q32 = (u128::from(t_ppm) << 32) / u128::from(UTILITY_SCORE_SCALE);
    exp_neg_q32_to_ppm(t_q32)
}

/// Computes `exp(-t_q32)` in ppm (`[0, 1_000_000]`) for `t_q32 >= 0` using range reduction
/// by `ln(2)` and a 10-term positive Taylor series for `exp(r)`.
fn exp_neg_q32_to_ppm(t_q32: u128) -> u32 {
    if t_q32 == 0 {
        return UTILITY_SCORE_SCALE;
    }
    let k = (t_q32 / LN2_Q32) as u32;
    if k >= 24 {
        return 0;
    }
    let r = t_q32 % LN2_Q32;

    let mut sum = ONE_Q32;
    let mut term = ONE_Q32;
    for n in 1_u128..=10 {
        term = (term * r) / (ONE_Q32 * n);
        sum += term;
    }

    let exp_neg_r_q32 = (ONE_Q32 * ONE_Q32 + (sum / 2)) / sum;
    let exp_neg_q32 = exp_neg_r_q32 >> k;
    let ppm = (exp_neg_q32 * u128::from(UTILITY_SCORE_SCALE) + (ONE_Q32 >> 1)) >> 32;
    u32::try_from(ppm.min(u128::from(UTILITY_SCORE_SCALE))).unwrap_or(UTILITY_SCORE_SCALE)
}

/// Computes `-ln(score_ppm / 1_000_000)` in Q32 fixed-point for `score_ppm in [1, 1_000_000]`.
fn neg_ln_unit_ppm_q32(score_ppm: u32) -> u128 {
    let clamped = score_ppm.clamp(1, UTILITY_SCORE_SCALE);
    if clamped == UTILITY_SCORE_SCALE {
        return 0;
    }

    let mut x_q32 = (u128::from(clamped) << 32) / u128::from(UTILITY_SCORE_SCALE);
    if x_q32 == 0 {
        x_q32 = 1;
    }
    let half_q32 = ONE_Q32 >> 1;
    let mut shifts: u128 = 0;
    while x_q32 < half_q32 {
        x_q32 <<= 1;
        shifts += 1;
    }

    // `x_q32 in [0.5, 1.0]` -> `t = (1 - x) / (1 + x) in [0, 1/3]`.
    // `-ln(x) = 2 * (t + t^3/3 + t^5/5 + t^7/7 + t^9/9 + t^11/11)`.
    let numer = ONE_Q32 - x_q32;
    let denom = ONE_Q32 + x_q32;
    let t = (numer * ONE_Q32 + (denom / 2)) / denom;
    let t2 = (t * t) >> 32;

    let mut pow = t;
    let mut series = t;
    for odd in [3_u128, 5, 7, 9, 11] {
        pow = (pow * t2) >> 32;
        series += pow / odd;
    }

    shifts * LN2_Q32 + (series << 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitization_handles_nan_inf_and_out_of_bounds_without_panic() {
        assert_eq!(sanitize_unit_f32(f32::NAN), 0);
        assert_eq!(sanitize_unit_f32(f32::NEG_INFINITY), 0);
        assert_eq!(sanitize_unit_f32(-5.0), 0);
        assert_eq!(sanitize_unit_f32(f32::INFINITY), UTILITY_SCORE_SCALE);
        assert_eq!(sanitize_unit_f32(99.0), UTILITY_SCORE_SCALE);
        assert_eq!(sanitize_unit_f32(0.5), 500_000);

        assert_eq!(sanitize_unit_f64(f64::NAN), 0);
        assert_eq!(sanitize_unit_f64(f64::NEG_INFINITY), 0);
        assert_eq!(sanitize_unit_f64(f64::INFINITY), UTILITY_SCORE_SCALE);
        assert_eq!(sanitize_unit_f64(0.25), 250_000);

        assert_eq!(sanitize_range_f32(f32::NAN, 0.0, 100.0), 0);
        assert_eq!(sanitize_range_f32(f32::NEG_INFINITY, 0.0, 100.0), 0);
        assert_eq!(
            sanitize_range_f32(f32::INFINITY, 0.0, 100.0),
            UTILITY_SCORE_SCALE
        );
        assert_eq!(sanitize_range_f32(50.0, 100.0, 0.0), 0);
        assert_eq!(sanitize_range_f32(50.0, f32::NAN, 100.0), 0);
        assert_eq!(sanitize_range_f32(50.0, 0.0, 100.0), 500_000);

        assert_eq!(sanitize_range_i64(25, 0, 100), 250_000);
        assert_eq!(sanitize_range_i64(-10, 0, 100), 0);
        assert_eq!(sanitize_range_i64(200, 0, 100), UTILITY_SCORE_SCALE);
        assert_eq!(sanitize_range_i64(50, 100, 100), 0);
    }

    #[test]
    fn all_four_response_curves_evaluate_accurately_and_monotonically() {
        let lin = ResponseCurve::linear();
        assert_eq!(lin.evaluate_ppm(0), 0);
        assert_eq!(lin.evaluate_ppm(500_000), 500_000);
        assert_eq!(lin.evaluate_ppm(UTILITY_SCORE_SCALE), UTILITY_SCORE_SCALE);
        assert_eq!(lin.evaluate_f32(f32::NAN), 0);
        assert_eq!(lin.evaluate_f32(f32::INFINITY), UTILITY_SCORE_SCALE);

        let lin_inv = ResponseCurve::linear_inverted();
        assert_eq!(lin_inv.evaluate_ppm(250_000), 750_000);

        let quad = ResponseCurve::quadratic(false);
        assert_eq!(quad.evaluate_ppm(0), 0);
        assert_eq!(quad.evaluate_ppm(500_000), 250_000);
        assert_eq!(quad.evaluate_ppm(UTILITY_SCORE_SCALE), UTILITY_SCORE_SCALE);

        let log = ResponseCurve::logistic(10_000_000, 500_000, false);
        let low = log.evaluate_ppm(100_000);
        let mid = log.evaluate_ppm(500_000);
        let high = log.evaluate_ppm(900_000);
        assert_eq!(mid, 500_000);
        assert!(low < 30_000, "expected low logistic output, got {low}");
        assert!(high > 970_000, "expected high logistic output, got {high}");
        assert_eq!(low + high, UTILITY_SCORE_SCALE);

        let step = ResponseCurve::step(600_000, 100_000, 900_000);
        assert_eq!(step.evaluate_ppm(599_999), 100_000);
        assert_eq!(step.evaluate_ppm(600_000), 900_000);
    }

    #[test]
    fn geometric_mean_and_weighted_product_match_expected_math() {
        let sig_a = SignalId::new(1);
        let sig_b = SignalId::new(2);
        let mut signals = UtilitySignalSet::new();
        signals.set_ppm(sig_a, 250_000).set_ppm(sig_b, 1_000_000);

        let mut geom_action = UtilityActionSpec::new(ActionId::new(1))
            .with_aggregation(ScoreAggregation::GeometricMean);
        geom_action
            .add_consideration(ConsiderationSpec::new(
                ConsiderationId::new(1),
                sig_a,
                ResponseCurve::linear(),
            ))
            .expect("c1");
        geom_action
            .add_consideration(ConsiderationSpec::new(
                ConsiderationId::new(2),
                sig_b,
                ResponseCurve::linear(),
            ))
            .expect("c2");

        let geom = evaluate_action_considerations(&geom_action, &signals);
        assert!(
            geom.abs_diff(500_000) <= 2,
            "sqrt(0.25 * 1.0) should be ~500_000 ppm, got {geom}"
        );

        let mut prod_action = UtilityActionSpec::new(ActionId::new(2))
            .with_aggregation(ScoreAggregation::WeightedProduct);
        prod_action
            .add_consideration(ConsiderationSpec::new(
                ConsiderationId::new(1),
                sig_a,
                ResponseCurve::linear(),
            ))
            .expect("c1");
        prod_action
            .add_consideration(ConsiderationSpec::new(
                ConsiderationId::new(2),
                sig_b,
                ResponseCurve::linear(),
            ))
            .expect("c2");
        assert_eq!(
            evaluate_action_considerations(&prod_action, &signals),
            250_000
        );

        // Zero veto check for both aggregation modes.
        signals.set_ppm(sig_a, 0);
        assert_eq!(evaluate_action_considerations(&geom_action, &signals), 0);
        assert_eq!(evaluate_action_considerations(&prod_action, &signals), 0);
    }

    #[test]
    fn tie_breaks_strictly_by_ascending_action_id() {
        let sig = SignalId::new(1);
        let mut scorer = UtilityScorer::with_config(UtilityScorerConfig {
            default_hysteresis_bonus_ppm: 0,
            history_capacity: 16,
        })
        .expect("config");

        for raw in [30_u64, 10, 20] {
            let mut action = UtilityActionSpec::new(ActionId::new(raw));
            action
                .add_consideration(ConsiderationSpec::new(
                    ConsiderationId::new(1),
                    sig,
                    ResponseCurve::linear(),
                ))
                .expect("consideration");
            scorer.register_action(action).expect("register");
        }

        let mut signals = UtilitySignalSet::new();
        signals.set_ppm(sig, 700_000);
        let decision = scorer.step(&signals);
        assert_eq!(decision.selected, Some(ActionId::new(10)));
        assert_eq!(decision.winning_score_ppm, 700_000);
    }

    #[test]
    fn hysteresis_prevents_boundary_oscillation_and_cooldown_gates_reselection() {
        let sig_a = SignalId::new(1);
        let sig_b = SignalId::new(2);
        let mut scorer = UtilityScorer::with_config(UtilityScorerConfig {
            default_hysteresis_bonus_ppm: 100_000,
            history_capacity: 32,
        })
        .expect("config");

        let mut a = UtilityActionSpec::new(ActionId::new(1));
        a.add_consideration(ConsiderationSpec::new(
            ConsiderationId::new(1),
            sig_a,
            ResponseCurve::linear(),
        ))
        .expect("c");
        scorer.register_action(a).expect("reg a");

        let mut b = UtilityActionSpec::new(ActionId::new(2)).with_cooldown_ticks(3);
        b.add_consideration(ConsiderationSpec::new(
            ConsiderationId::new(1),
            sig_b,
            ResponseCurve::linear(),
        ))
        .expect("c");
        scorer.register_action(b).expect("reg b");

        let mut signals = UtilitySignalSet::new();
        signals.set_ppm(sig_a, 600_000).set_ppm(sig_b, 550_000);
        let d1 = scorer.step(&signals);
        assert_eq!(d1.selected, Some(ActionId::new(1)));

        // Action 2 edges ahead by 50_000 ppm (< 100_000 hysteresis bonus), so action 1 holds.
        signals.set_ppm(sig_a, 600_000).set_ppm(sig_b, 650_000);
        let d2 = scorer.step(&signals);
        assert_eq!(d2.selected, Some(ActionId::new(1)));
        assert!(!d2.switched);

        // Action 2 surges past hysteresis threshold (600_000 + 100_000 < 750_000) -> switches & enters 3-tick cooldown.
        signals.set_ppm(sig_a, 600_000).set_ppm(sig_b, 750_000);
        let d3 = scorer.step(&signals);
        assert_eq!(d3.selected, Some(ActionId::new(2)));
        assert!(d3.switched);
        assert_eq!(scorer.cooldown_remaining(ActionId::new(2)), 3);

        // Next 2 ticks (tick 4 and tick 5): action 2 is on cooldown (expiry = tick 6).
        let d4 = scorer.step(&signals);
        assert_eq!(d4.selected, Some(ActionId::new(1)));
        let d5 = scorer.step(&signals);
        assert_eq!(d5.selected, Some(ActionId::new(1)));

        // Tick 6: cooldown expired, action 2 wins again (750_000 > 600_000 + 100_000).
        let d6 = scorer.step(&signals);
        assert_eq!(d6.selected, Some(ActionId::new(2)));
    }

    #[test]
    fn pie_participant_roundtrip_leaves_zero_residue() {
        let sig = SignalId::new(1);
        let mut scorer = UtilityScorer::new();
        let mut action = UtilityActionSpec::new(ActionId::new(1)).with_cooldown_ticks(10);
        action
            .add_consideration(ConsiderationSpec::new(
                ConsiderationId::new(1),
                sig,
                ResponseCurve::linear(),
            ))
            .expect("c");
        scorer.register_action(action).expect("reg");

        let pre_hash = scorer.state_hash();
        scorer.capture_pie_snapshot();

        let mut signals = UtilitySignalSet::new();
        signals.set_ppm(sig, 800_000);
        let _ = scorer.step(&signals);
        assert_ne!(scorer.state_hash(), pre_hash);
        assert_eq!(scorer.current_action(), Some(ActionId::new(1)));
        assert_eq!(scorer.cooldown_remaining(ActionId::new(1)), 10);
        assert_eq!(scorer.decision_history().len(), 1);

        scorer.reset_pie_state();
        scorer.restore_pie_snapshot();

        assert_eq!(scorer.participant_name(), "utility_scorer");
        assert_eq!(scorer.current_tick(), 0);
        assert_eq!(scorer.current_action(), None);
        assert_eq!(scorer.cooldown_remaining(ActionId::new(1)), 0);
        assert!(scorer.decision_history().is_empty());
        assert_eq!(scorer.state_hash(), pre_hash);
    }
}
