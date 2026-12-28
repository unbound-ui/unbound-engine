use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for [`AnimBlendLayerWeightGovernor::state_digest`].
pub const ANIM_BLEND_LAYER_WEIGHT_GOVERNOR_HASH_DOMAIN: &[u8] =
    b"unbound.animation.anim_blend_layer_weight_governor.v1";

/// Fixed-point basis-point scale (`10_000 == 1.0` / `100%`).
pub const BLEND_LAYER_WEIGHT_BPS_SCALE: u32 = 10_000;

/// Maximum valid layer weight in basis points (`10_000 == 1.0`).
pub const BLEND_LAYER_WEIGHT_BPS_MAX: u32 = BLEND_LAYER_WEIGHT_BPS_SCALE;

/// Default silent culling threshold in basis points (`10 == 0.1%`).
pub const BLEND_LAYER_DEFAULT_CULL_THRESHOLD_BPS: u32 = 10;

/// Default maximum layer count per governor instance.
pub const BLEND_LAYER_DEFAULT_MAX_LAYERS: usize = 64;

/// Default maximum single-step timestep in milliseconds.
pub const BLEND_LAYER_DEFAULT_MAX_STEP_DT_MS: u32 = 250;

const BPS_SCALE_U128: u128 = 10_000;

/// Stable identifier for an animation blend layer managed by [`AnimBlendLayerWeightGovernor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlendLayerId(pub u32);

/// Semantic role of a blend layer in the animation stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlendLayerKind {
    /// Primary locomotion or full-body base layer.
    Base,
    /// Masked upper-body overlay layer.
    UpperBody,
    /// Independent additive offset layer (excluded from unit pose normalization).
    Additive,
    /// High-priority override layer that automatically ducks lower-priority layers.
    Override,
}

impl BlendLayerKind {
    #[inline]
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Base => 0,
            Self::UpperBody => 1,
            Self::Additive => 2,
            Self::Override => 3,
        }
    }

    /// Returns `true` when this layer participates in non-additive pose weight normalization.
    #[inline]
    #[must_use]
    pub const fn participates_in_normalization(self) -> bool {
        !matches!(self, Self::Additive)
    }
}

/// Deterministic integer easing curve for fade-in and fade-out transitions.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlendTransitionCurve {
    /// Snaps immediately to the target weight on the next step.
    Instant,
    /// Constant-rate linear interpolation.
    #[default]
    Linear,
    /// Cubic Hermite smoothstep (`3t^2 - 2t^3`) evaluated in pure integer arithmetic.
    SmoothStep,
    /// Quadratic ease-in (`t^2`).
    EaseInQuad,
    /// Quadratic ease-out (`1 - (1 - t)^2`).
    EaseOutQuad,
}

impl BlendTransitionCurve {
    #[inline]
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Instant => 0,
            Self::Linear => 1,
            Self::SmoothStep => 2,
            Self::EaseInQuad => 3,
            Self::EaseOutQuad => 4,
        }
    }
}

/// Evaluates `curve` at `elapsed_ms / duration_ms`, returning progress in `0..=10_000` bps.
#[inline]
#[must_use]
pub fn evaluate_transition_curve_bps(
    curve: BlendTransitionCurve,
    elapsed_ms: u32,
    duration_ms: u32,
) -> u32 {
    if duration_ms == 0 || matches!(curve, BlendTransitionCurve::Instant) {
        return BLEND_LAYER_WEIGHT_BPS_MAX;
    }
    if elapsed_ms == 0 {
        return 0;
    }
    if elapsed_ms >= duration_ms {
        return BLEND_LAYER_WEIGHT_BPS_MAX;
    }

    let t = (u128::from(elapsed_ms) * BPS_SCALE_U128) / u128::from(duration_ms);
    let eased = match curve {
        BlendTransitionCurve::Instant => BPS_SCALE_U128,
        BlendTransitionCurve::Linear => t,
        BlendTransitionCurve::SmoothStep => {
            let t2 = t * t;
            let t3 = t2 * t;
            let numerator = (3 * t2 * BPS_SCALE_U128).saturating_sub(2 * t3);
            numerator / (BPS_SCALE_U128 * BPS_SCALE_U128)
        }
        BlendTransitionCurve::EaseInQuad => (t * t) / BPS_SCALE_U128,
        BlendTransitionCurve::EaseOutQuad => {
            let inv = BPS_SCALE_U128.saturating_sub(t);
            BPS_SCALE_U128.saturating_sub((inv * inv) / BPS_SCALE_U128)
        }
    };
    (eased.min(BPS_SCALE_U128)) as u32
}

/// Linearly interpolates between `start_bps` and `target_bps` using `alpha_bps` in `0..=10_000`.
#[inline]
#[must_use]
pub fn lerp_weight_bps(start_bps: u32, target_bps: u32, alpha_bps: u32) -> u32 {
    let clamped_alpha = alpha_bps.min(BLEND_LAYER_WEIGHT_BPS_MAX);
    if clamped_alpha == 0 {
        return start_bps.min(BLEND_LAYER_WEIGHT_BPS_MAX);
    }
    if clamped_alpha == BLEND_LAYER_WEIGHT_BPS_MAX {
        return target_bps.min(BLEND_LAYER_WEIGHT_BPS_MAX);
    }
    let start = i64::from(start_bps.min(BLEND_LAYER_WEIGHT_BPS_MAX));
    let target = i64::from(target_bps.min(BLEND_LAYER_WEIGHT_BPS_MAX));
    let delta = target - start;
    let step = (delta * i64::from(clamped_alpha)) / i64::from(BLEND_LAYER_WEIGHT_BPS_SCALE);
    (start + step).clamp(0, i64::from(BLEND_LAYER_WEIGHT_BPS_MAX)) as u32
}

/// Fade-in / fade-out transition policy attached to a layer or target-weight update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlendTransitionPolicy {
    /// Interpolation curve used during transitions.
    pub curve: BlendTransitionCurve,
    /// Duration in milliseconds when increasing weight (`0` means instant).
    pub fade_in_ms: u32,
    /// Duration in milliseconds when decreasing weight (`0` means instant).
    pub fade_out_ms: u32,
}

impl BlendTransitionPolicy {
    /// Instant snap transition with zero fade duration.
    pub const INSTANT: Self = Self {
        curve: BlendTransitionCurve::Instant,
        fade_in_ms: 0,
        fade_out_ms: 0,
    };

    /// Constructs a symmetric fade policy with identical fade-in and fade-out durations.
    #[inline]
    #[must_use]
    pub const fn symmetric(curve: BlendTransitionCurve, duration_ms: u32) -> Self {
        Self {
            curve,
            fade_in_ms: duration_ms,
            fade_out_ms: duration_ms,
        }
    }
}

impl Default for BlendTransitionPolicy {
    fn default() -> Self {
        Self {
            curve: BlendTransitionCurve::SmoothStep,
            fade_in_ms: 150,
            fade_out_ms: 150,
        }
    }
}

/// Normalization strategy applied to active non-additive layers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WeightNormalizationMode {
    /// Scale non-additive active layers to sum to `10_000` bps only when their sum exceeds `10_000`.
    #[default]
    CapToUnit,
    /// Always scale non-additive active layers to sum to exactly `10_000` bps whenever any is active.
    ExactUnit,
    /// Leave post-duck, post-cull effective weights unnormalized.
    Disabled,
}

impl WeightNormalizationMode {
    #[inline]
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::CapToUnit => 0,
            Self::ExactUnit => 1,
            Self::Disabled => 2,
        }
    }
}

/// Global configuration for [`AnimBlendLayerWeightGovernor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlendLayerGovernorConfig {
    /// Maximum number of layers that can be registered simultaneously.
    pub max_layers: usize,
    /// Maximum accepted `dt_ms` per [`AnimBlendLayerWeightGovernor::step`] call.
    pub max_step_dt_ms: u32,
    /// Post-duck weights strictly below this threshold (bps) are culled to `0`.
    pub silent_cull_threshold_bps: u32,
    /// Normalization strategy for non-additive active layers.
    pub normalization_mode: WeightNormalizationMode,
}

impl Default for BlendLayerGovernorConfig {
    fn default() -> Self {
        Self {
            max_layers: BLEND_LAYER_DEFAULT_MAX_LAYERS,
            max_step_dt_ms: BLEND_LAYER_DEFAULT_MAX_STEP_DT_MS,
            silent_cull_threshold_bps: BLEND_LAYER_DEFAULT_CULL_THRESHOLD_BPS,
            normalization_mode: WeightNormalizationMode::CapToUnit,
        }
    }
}

/// Static + initial specification used to register a layer in [`AnimBlendLayerWeightGovernor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlendLayerSpec {
    /// Unique layer identifier.
    pub id: BlendLayerId,
    /// Semantic layer kind (`Base`, `UpperBody`, `Additive`, or `Override`).
    pub kind: BlendLayerKind,
    /// Priority rank (higher values take precedence for ducking and remainder tie-breaks).
    pub priority: i32,
    /// Initial current weight in basis points (`0..=10_000`).
    pub initial_weight_bps: u32,
    /// Ducking strength in basis points (`0..=10_000`) exerted on lower layers when `kind == Override`.
    pub override_ducking_bps: u32,
    /// When `true`, higher-priority `Override` layers do not duck this layer.
    pub duck_immune: bool,
    /// Default transition policy used for subsequent target-weight changes.
    pub transition_policy: BlendTransitionPolicy,
}

impl BlendLayerSpec {
    /// Constructs a layer specification with sensible defaults for `kind`.
    #[inline]
    #[must_use]
    pub fn new(id: BlendLayerId, kind: BlendLayerKind, priority: i32) -> Self {
        Self {
            id,
            kind,
            priority,
            initial_weight_bps: if matches!(kind, BlendLayerKind::Base) {
                BLEND_LAYER_WEIGHT_BPS_MAX
            } else {
                0
            },
            override_ducking_bps: if matches!(kind, BlendLayerKind::Override) {
                BLEND_LAYER_WEIGHT_BPS_MAX
            } else {
                0
            },
            duck_immune: false,
            transition_policy: BlendTransitionPolicy::default(),
        }
    }
}

/// Read-only inspection view of a registered layer's internal state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlendLayerState {
    pub id: BlendLayerId,
    pub kind: BlendLayerKind,
    pub priority: i32,
    pub current_weight_bps: u32,
    pub target_weight_bps: u32,
    pub override_ducking_bps: u32,
    pub duck_immune: bool,
    pub muted: bool,
    pub transitioning: bool,
    pub transition_elapsed_ms: u32,
    pub transition_duration_ms: u32,
    pub transition_policy: BlendTransitionPolicy,
}

/// Evaluated per-layer effective weight breakdown for a single tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlendLayerEffectiveWeight {
    /// Layer identifier.
    pub id: BlendLayerId,
    /// Semantic layer kind.
    pub kind: BlendLayerKind,
    /// Layer priority.
    pub priority: i32,
    /// Raw interpolated weight in bps (`0` if muted).
    pub raw_weight_bps: u32,
    /// Multiplicative pass-through factor applied by higher-priority overrides (`0..=10_000`).
    pub duck_pass_through_bps: u32,
    /// Weight after applying override ducking (`0..=10_000`).
    pub ducked_weight_bps: u32,
    /// Final effective weight after silent culling and normalization (`0..=10_000`).
    pub effective_weight_bps: u32,
    /// Whether the layer is explicitly muted.
    pub muted: bool,
    /// Whether the layer was culled to zero (muted, zero weight, or below cull threshold).
    pub culled: bool,
}

/// Complete deterministic snapshot of evaluated layer weights at a simulation tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlendLayerWeightSnapshot {
    /// Simulation tick counter at the time of evaluation.
    pub tick: u64,
    /// Cumulative elapsed simulation time in milliseconds.
    pub elapsed_total_ms: u64,
    /// Sum of final effective weights across non-additive layers (bps).
    pub pose_weight_sum_bps: u32,
    /// Sum of final effective weights across additive layers (bps).
    pub additive_weight_sum_bps: u32,
    /// Number of non-culled active layers.
    pub active_layer_count: usize,
    /// Number of culled layers (muted or below silent cull threshold).
    pub culled_layer_count: usize,
    /// Per-layer evaluated weights in deterministic ascending [`BlendLayerId`] order.
    pub layers: Vec<BlendLayerEffectiveWeight>,
    /// Domain-separated `blake3` digest of the governor state at this tick.
    pub state_digest: [u8; 32],
}

impl BlendLayerWeightSnapshot {
    /// Looks up the evaluated entry for `id` using binary search on ascending [`BlendLayerId`].
    #[must_use]
    pub fn layer(&self, id: BlendLayerId) -> Option<&BlendLayerEffectiveWeight> {
        self.layers
            .binary_search_by_key(&id, |entry| entry.id)
            .ok()
            .and_then(|idx| self.layers.get(idx))
    }

    /// Returns the final effective weight in bps for `id`, or `0` if absent.
    #[inline]
    #[must_use]
    pub fn effective_weight_bps(&self, id: BlendLayerId) -> u32 {
        self.layer(id).map_or(0, |entry| entry.effective_weight_bps)
    }
}

/// Error returned by [`AnimBlendLayerWeightGovernor`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlendLayerGovernorError {
    InvalidConfig(&'static str),
    CapacityExceeded { max_layers: usize },
    DuplicateLayer(BlendLayerId),
    LayerNotRegistered(BlendLayerId),
    InvalidWeightBps(u32),
    InvalidDuckingBps(u32),
    InvalidDtMs(u32),
}

impl fmt::Display for BlendLayerGovernorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => {
                write!(f, "invalid blend layer weight governor config: {reason}")
            }
            Self::CapacityExceeded { max_layers } => {
                write!(f, "blend layer capacity exceeded (max_layers={max_layers})")
            }
            Self::DuplicateLayer(id) => {
                write!(f, "blend layer {} is already registered", id.0)
            }
            Self::LayerNotRegistered(id) => {
                write!(f, "blend layer {} is not registered", id.0)
            }
            Self::InvalidWeightBps(weight) => {
                write!(
                    f,
                    "invalid blend layer weight_bps {weight} (must be <= {BLEND_LAYER_WEIGHT_BPS_MAX})"
                )
            }
            Self::InvalidDuckingBps(ducking) => {
                write!(
                    f,
                    "invalid override_ducking_bps {ducking} (must be <= {BLEND_LAYER_WEIGHT_BPS_MAX})"
                )
            }
            Self::InvalidDtMs(dt_ms) => {
                write!(f, "invalid blend layer step dt_ms: {dt_ms}")
            }
        }
    }
}

impl std::error::Error for BlendLayerGovernorError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveTransition {
    start_weight_bps: u32,
    target_weight_bps: u32,
    elapsed_ms: u32,
    duration_ms: u32,
    curve: BlendTransitionCurve,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LayerRuntime {
    kind: BlendLayerKind,
    priority: i32,
    current_weight_bps: u32,
    target_weight_bps: u32,
    override_ducking_bps: u32,
    duck_immune: bool,
    transition_policy: BlendTransitionPolicy,
    active_transition: Option<ActiveTransition>,
}

impl LayerRuntime {
    fn from_spec(spec: BlendLayerSpec) -> Self {
        Self {
            kind: spec.kind,
            priority: spec.priority,
            current_weight_bps: spec.initial_weight_bps,
            target_weight_bps: spec.initial_weight_bps,
            override_ducking_bps: spec.override_ducking_bps,
            duck_immune: spec.duck_immune,
            transition_policy: spec.transition_policy,
            active_transition: None,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct GovernorRuntimeState {
    layers: BTreeMap<BlendLayerId, LayerRuntime>,
    muted_layers: BTreeSet<BlendLayerId>,
    tick_counter: u64,
    elapsed_total_ms: u64,
    total_transitions_started: u64,
    total_transitions_completed: u64,
}

/// Deterministic, pure-integer animation blend layer weight governor.
///
/// Manages multi-layer (`Base` / `UpperBody` / `Additive` / `Override`) weight transitions
/// in basis points (`0..=10_000`), automatic high-priority override ducking of lower layers,
/// mute and silent-threshold culling, deterministic largest-remainder unit normalization,
/// domain-separated `blake3` state digests, and zero-residue [`PieParticipant`] snapshots.
#[derive(Debug, Clone)]
pub struct AnimBlendLayerWeightGovernor {
    config: BlendLayerGovernorConfig,
    runtime: GovernorRuntimeState,
    pie_snapshot: Option<GovernorRuntimeState>,
}

impl AnimBlendLayerWeightGovernor {
    /// Creates a new governor after validating `config`.
    pub fn new(config: BlendLayerGovernorConfig) -> Result<Self, BlendLayerGovernorError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            runtime: GovernorRuntimeState::default(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable governor configuration.
    #[inline]
    #[must_use]
    pub fn config(&self) -> &BlendLayerGovernorConfig {
        &self.config
    }

    /// Returns the number of currently registered layers.
    #[inline]
    #[must_use]
    pub fn layer_count(&self) -> usize {
        self.runtime.layers.len()
    }

    /// Returns `true` if `id` is registered.
    #[inline]
    #[must_use]
    pub fn contains_layer(&self, id: BlendLayerId) -> bool {
        self.runtime.layers.contains_key(&id)
    }

    /// Returns all registered layer IDs in deterministic ascending order.
    #[must_use]
    pub fn layer_ids(&self) -> Vec<BlendLayerId> {
        self.runtime.layers.keys().copied().collect()
    }

    /// Returns the current simulation tick counter.
    #[inline]
    #[must_use]
    pub fn tick_counter(&self) -> u64 {
        self.runtime.tick_counter
    }

    /// Returns the cumulative elapsed simulation time in milliseconds.
    #[inline]
    #[must_use]
    pub fn elapsed_total_ms(&self) -> u64 {
        self.runtime.elapsed_total_ms
    }

    /// Registers a new blend layer.
    pub fn register_layer(&mut self, spec: BlendLayerSpec) -> Result<(), BlendLayerGovernorError> {
        validate_layer_spec(&spec)?;
        if self.runtime.layers.contains_key(&spec.id) {
            return Err(BlendLayerGovernorError::DuplicateLayer(spec.id));
        }
        if self.runtime.layers.len() >= self.config.max_layers {
            return Err(BlendLayerGovernorError::CapacityExceeded {
                max_layers: self.config.max_layers,
            });
        }
        self.runtime
            .layers
            .insert(spec.id, LayerRuntime::from_spec(spec));
        Ok(())
    }

    /// Removes a layer and its mute flag, returning `true` if it existed.
    pub fn unregister_layer(&mut self, id: BlendLayerId) -> bool {
        self.runtime.muted_layers.remove(&id);
        self.runtime.layers.remove(&id).is_some()
    }

    /// Updates a layer's default transition policy.
    pub fn set_transition_policy(
        &mut self,
        id: BlendLayerId,
        policy: BlendTransitionPolicy,
    ) -> Result<(), BlendLayerGovernorError> {
        let Some(layer) = self.runtime.layers.get_mut(&id) else {
            return Err(BlendLayerGovernorError::LayerNotRegistered(id));
        };
        layer.transition_policy = policy;
        Ok(())
    }

    /// Updates a layer's override ducking strength in basis points (`0..=10_000`).
    pub fn set_override_ducking_bps(
        &mut self,
        id: BlendLayerId,
        override_ducking_bps: u32,
    ) -> Result<(), BlendLayerGovernorError> {
        if override_ducking_bps > BLEND_LAYER_WEIGHT_BPS_MAX {
            return Err(BlendLayerGovernorError::InvalidDuckingBps(
                override_ducking_bps,
            ));
        }
        let Some(layer) = self.runtime.layers.get_mut(&id) else {
            return Err(BlendLayerGovernorError::LayerNotRegistered(id));
        };
        layer.override_ducking_bps = override_ducking_bps;
        Ok(())
    }

    /// Sets whether `id` is muted. Muted layers contribute `0` weight and do not duck others.
    pub fn set_muted(
        &mut self,
        id: BlendLayerId,
        muted: bool,
    ) -> Result<(), BlendLayerGovernorError> {
        if !self.runtime.layers.contains_key(&id) {
            return Err(BlendLayerGovernorError::LayerNotRegistered(id));
        }
        if muted {
            self.runtime.muted_layers.insert(id);
        } else {
            self.runtime.muted_layers.remove(&id);
        }
        Ok(())
    }

    /// Returns `true` if `id` is currently muted.
    #[inline]
    #[must_use]
    pub fn is_muted(&self, id: BlendLayerId) -> bool {
        self.runtime.muted_layers.contains(&id)
    }

    /// Sets the target weight for `id` using the layer's default [`BlendTransitionPolicy`].
    pub fn set_target_weight(
        &mut self,
        id: BlendLayerId,
        target_weight_bps: u32,
    ) -> Result<(), BlendLayerGovernorError> {
        let policy = self
            .runtime
            .layers
            .get(&id)
            .ok_or(BlendLayerGovernorError::LayerNotRegistered(id))?
            .transition_policy;
        self.set_target_weight_with_policy(id, target_weight_bps, policy)
    }

    /// Sets the target weight for `id` using an explicit [`BlendTransitionPolicy`].
    pub fn set_target_weight_with_policy(
        &mut self,
        id: BlendLayerId,
        target_weight_bps: u32,
        policy: BlendTransitionPolicy,
    ) -> Result<(), BlendLayerGovernorError> {
        if target_weight_bps > BLEND_LAYER_WEIGHT_BPS_MAX {
            return Err(BlendLayerGovernorError::InvalidWeightBps(target_weight_bps));
        }
        let Some(layer) = self.runtime.layers.get_mut(&id) else {
            return Err(BlendLayerGovernorError::LayerNotRegistered(id));
        };

        layer.target_weight_bps = target_weight_bps;
        if layer.current_weight_bps == target_weight_bps {
            layer.active_transition = None;
            return Ok(());
        }

        let duration_ms = if target_weight_bps > layer.current_weight_bps {
            policy.fade_in_ms
        } else {
            policy.fade_out_ms
        };

        if duration_ms == 0 || matches!(policy.curve, BlendTransitionCurve::Instant) {
            layer.current_weight_bps = target_weight_bps;
            layer.active_transition = None;
            self.runtime.total_transitions_started =
                self.runtime.total_transitions_started.saturating_add(1);
            self.runtime.total_transitions_completed =
                self.runtime.total_transitions_completed.saturating_add(1);
            return Ok(());
        }

        layer.active_transition = Some(ActiveTransition {
            start_weight_bps: layer.current_weight_bps,
            target_weight_bps,
            elapsed_ms: 0,
            duration_ms,
            curve: policy.curve,
        });
        self.runtime.total_transitions_started =
            self.runtime.total_transitions_started.saturating_add(1);
        Ok(())
    }

    /// Convenience helper to fade `id` in to full weight (`10_000` bps) using its default policy.
    pub fn fade_in(&mut self, id: BlendLayerId) -> Result<(), BlendLayerGovernorError> {
        self.set_target_weight(id, BLEND_LAYER_WEIGHT_BPS_MAX)
    }

    /// Convenience helper to fade `id` out to zero weight (`0` bps) using its default policy.
    pub fn fade_out(&mut self, id: BlendLayerId) -> Result<(), BlendLayerGovernorError> {
        self.set_target_weight(id, 0)
    }

    /// Returns a read-only inspection snapshot of a single layer's state.
    #[must_use]
    pub fn layer_state(&self, id: BlendLayerId) -> Option<BlendLayerState> {
        let layer = self.runtime.layers.get(&id)?;
        let (transitioning, transition_elapsed_ms, transition_duration_ms) =
            match layer.active_transition {
                Some(tr) => (true, tr.elapsed_ms, tr.duration_ms),
                None => (false, 0, 0),
            };
        Some(BlendLayerState {
            id,
            kind: layer.kind,
            priority: layer.priority,
            current_weight_bps: layer.current_weight_bps,
            target_weight_bps: layer.target_weight_bps,
            override_ducking_bps: layer.override_ducking_bps,
            duck_immune: layer.duck_immune,
            muted: self.runtime.muted_layers.contains(&id),
            transitioning,
            transition_elapsed_ms,
            transition_duration_ms,
            transition_policy: layer.transition_policy,
        })
    }

    /// Advances all active fade transitions by `dt_ms` and returns the evaluated weight snapshot.
    pub fn step(
        &mut self,
        dt_ms: u32,
    ) -> Result<BlendLayerWeightSnapshot, BlendLayerGovernorError> {
        if dt_ms == 0 || dt_ms > self.config.max_step_dt_ms {
            return Err(BlendLayerGovernorError::InvalidDtMs(dt_ms));
        }

        self.runtime.tick_counter = self.runtime.tick_counter.saturating_add(1);
        self.runtime.elapsed_total_ms = self
            .runtime
            .elapsed_total_ms
            .saturating_add(u64::from(dt_ms));

        for layer in self.runtime.layers.values_mut() {
            let Some(mut tr) = layer.active_transition else {
                continue;
            };
            tr.elapsed_ms = tr.elapsed_ms.saturating_add(dt_ms).min(tr.duration_ms);
            if tr.elapsed_ms >= tr.duration_ms {
                layer.current_weight_bps = tr.target_weight_bps;
                layer.active_transition = None;
                self.runtime.total_transitions_completed =
                    self.runtime.total_transitions_completed.saturating_add(1);
            } else {
                let alpha_bps =
                    evaluate_transition_curve_bps(tr.curve, tr.elapsed_ms, tr.duration_ms);
                layer.current_weight_bps =
                    lerp_weight_bps(tr.start_weight_bps, tr.target_weight_bps, alpha_bps);
                layer.active_transition = Some(tr);
            }
        }

        Ok(self.evaluate_snapshot())
    }

    /// Evaluates the current effective layer weights without advancing simulation time.
    #[must_use]
    pub fn evaluate_snapshot(&self) -> BlendLayerWeightSnapshot {
        // Step 1: Collect raw weights (muted layers contribute 0).
        let mut raw_weights: BTreeMap<BlendLayerId, u32> = BTreeMap::new();
        for (&id, layer) in &self.runtime.layers {
            let raw = if self.runtime.muted_layers.contains(&id) {
                0
            } else {
                layer.current_weight_bps.min(BLEND_LAYER_WEIGHT_BPS_MAX)
            };
            raw_weights.insert(id, raw);
        }

        // Step 2: Evaluate Override layers in descending (priority, id) order so higher-priority
        // overrides can duck lower-priority overrides before they duck lower layers.
        let mut override_order: Vec<(i32, BlendLayerId)> = self
            .runtime
            .layers
            .iter()
            .filter_map(|(&id, layer)| {
                matches!(layer.kind, BlendLayerKind::Override).then_some((layer.priority, id))
            })
            .collect();
        override_order.sort_by_key(|&(priority, id)| (Reverse(priority), Reverse(id)));

        // (priority, id, effective_duck_suppression_bps)
        let mut active_duckers: Vec<(i32, BlendLayerId, u32)> =
            Vec::with_capacity(override_order.len());
        let mut pass_through_map: BTreeMap<BlendLayerId, u32> = BTreeMap::new();

        for (priority, id) in override_order {
            let Some(layer) = self.runtime.layers.get(&id) else {
                continue;
            };
            let raw = raw_weights.get(&id).copied().unwrap_or(0);
            let mut pass_through = BLEND_LAYER_WEIGHT_BPS_MAX;
            if !layer.duck_immune {
                for &(ducker_prio, _ducker_id, suppression_bps) in &active_duckers {
                    if priority < ducker_prio {
                        pass_through = scale_bps(
                            pass_through,
                            BLEND_LAYER_WEIGHT_BPS_MAX.saturating_sub(suppression_bps),
                        );
                    }
                }
            }
            pass_through_map.insert(id, pass_through);
            let ducked = scale_bps(raw, pass_through);
            if ducked > 0 && layer.override_ducking_bps > 0 {
                let suppression = scale_bps(ducked, layer.override_ducking_bps);
                if suppression > 0 {
                    active_duckers.push((priority, id, suppression));
                }
            }
        }

        // Step 3: Apply ducking and silent culling to every layer in ascending BlendLayerId order.
        let mut entries: Vec<BlendLayerEffectiveWeight> =
            Vec::with_capacity(self.runtime.layers.len());

        for (&id, layer) in &self.runtime.layers {
            let muted = self.runtime.muted_layers.contains(&id);
            let raw_weight_bps = raw_weights.get(&id).copied().unwrap_or(0);

            let duck_pass_through_bps = if matches!(layer.kind, BlendLayerKind::Override) {
                pass_through_map
                    .get(&id)
                    .copied()
                    .unwrap_or(BLEND_LAYER_WEIGHT_BPS_MAX)
            } else if layer.duck_immune {
                BLEND_LAYER_WEIGHT_BPS_MAX
            } else {
                let mut pass_through = BLEND_LAYER_WEIGHT_BPS_MAX;
                for &(ducker_prio, _ducker_id, suppression_bps) in &active_duckers {
                    if layer.priority <= ducker_prio {
                        pass_through = scale_bps(
                            pass_through,
                            BLEND_LAYER_WEIGHT_BPS_MAX.saturating_sub(suppression_bps),
                        );
                    }
                }
                pass_through
            };

            let ducked_weight_bps = scale_bps(raw_weight_bps, duck_pass_through_bps);
            let culled = muted
                || ducked_weight_bps == 0
                || ducked_weight_bps < self.config.silent_cull_threshold_bps;
            let effective_weight_bps = if culled { 0 } else { ducked_weight_bps };

            entries.push(BlendLayerEffectiveWeight {
                id,
                kind: layer.kind,
                priority: layer.priority,
                raw_weight_bps,
                duck_pass_through_bps,
                ducked_weight_bps,
                effective_weight_bps,
                muted,
                culled,
            });
        }

        // Step 4: Deterministic largest-remainder normalization for non-additive active layers.
        let pose_indices: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| {
                (!e.culled && e.kind.participates_in_normalization()).then_some(idx)
            })
            .collect();

        let raw_pose_sum: u64 = pose_indices
            .iter()
            .map(|&idx| u64::from(entries[idx].effective_weight_bps))
            .sum();

        let should_normalize = match self.config.normalization_mode {
            WeightNormalizationMode::CapToUnit => {
                raw_pose_sum > u64::from(BLEND_LAYER_WEIGHT_BPS_MAX)
            }
            WeightNormalizationMode::ExactUnit => raw_pose_sum > 0,
            WeightNormalizationMode::Disabled => false,
        };

        if should_normalize && raw_pose_sum > 0 {
            let sum_u128 = u128::from(raw_pose_sum);
            let mut floor_sum: u32 = 0;
            let mut remainders: Vec<(u128, i32, BlendLayerId, usize)> =
                Vec::with_capacity(pose_indices.len());

            for &idx in &pose_indices {
                let w = u128::from(entries[idx].effective_weight_bps);
                let num = w * BPS_SCALE_U128;
                let quotient = (num / sum_u128) as u32;
                let rem = num % sum_u128;
                entries[idx].effective_weight_bps = quotient;
                floor_sum = floor_sum.saturating_add(quotient);
                remainders.push((rem, entries[idx].priority, entries[idx].id, idx));
            }

            let deficit = BLEND_LAYER_WEIGHT_BPS_MAX.saturating_sub(floor_sum) as usize;
            if deficit > 0 {
                // Largest remainder first, then highest priority, then lowest BlendLayerId.
                remainders.sort_by_key(|&(rem, prio, id, _)| (Reverse(rem), Reverse(prio), id));
                for &(_, _, _, idx) in remainders.iter().take(deficit) {
                    entries[idx].effective_weight_bps =
                        entries[idx].effective_weight_bps.saturating_add(1);
                }
            }
        }

        let mut pose_weight_sum_bps: u32 = 0;
        let mut additive_weight_sum_bps: u32 = 0;
        let mut active_layer_count: usize = 0;
        let mut culled_layer_count: usize = 0;

        for entry in &entries {
            if entry.culled {
                culled_layer_count += 1;
            } else {
                active_layer_count += 1;
                if entry.kind.participates_in_normalization() {
                    pose_weight_sum_bps =
                        pose_weight_sum_bps.saturating_add(entry.effective_weight_bps);
                } else {
                    additive_weight_sum_bps =
                        additive_weight_sum_bps.saturating_add(entry.effective_weight_bps);
                }
            }
        }

        BlendLayerWeightSnapshot {
            tick: self.runtime.tick_counter,
            elapsed_total_ms: self.runtime.elapsed_total_ms,
            pose_weight_sum_bps,
            additive_weight_sum_bps,
            active_layer_count,
            culled_layer_count,
            layers: entries,
            state_digest: self.state_digest(),
        }
    }

    /// Clears all runtime layers, mutes, and counters for PIE reset.
    pub fn reset_for_pie(&mut self) {
        self.runtime = GovernorRuntimeState::default();
    }

    /// Computes a domain-separated `blake3` digest over configuration and all runtime state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ANIM_BLEND_LAYER_WEIGHT_GOVERNOR_HASH_DOMAIN);

        // Config
        hasher.write_u64(self.config.max_layers as u64);
        hasher.write_u32(self.config.max_step_dt_ms);
        hasher.write_u32(self.config.silent_cull_threshold_bps);
        hasher.write_u32(self.config.normalization_mode.discriminant());

        // Runtime counters
        hasher.write_u64(self.runtime.tick_counter);
        hasher.write_u64(self.runtime.elapsed_total_ms);
        hasher.write_u64(self.runtime.total_transitions_started);
        hasher.write_u64(self.runtime.total_transitions_completed);

        // Layers in deterministic BTreeMap order
        hasher.write_u64(self.runtime.layers.len() as u64);
        for (id, layer) in &self.runtime.layers {
            hasher.write_u32(id.0);
            hasher.write_u32(layer.kind.discriminant());
            hasher.write_i64(i64::from(layer.priority));
            hasher.write_u32(layer.current_weight_bps);
            hasher.write_u32(layer.target_weight_bps);
            hasher.write_u32(layer.override_ducking_bps);
            hasher.write_u32(u32::from(layer.duck_immune));
            hasher.write_u32(layer.transition_policy.curve.discriminant());
            hasher.write_u32(layer.transition_policy.fade_in_ms);
            hasher.write_u32(layer.transition_policy.fade_out_ms);
            match layer.active_transition {
                Some(tr) => {
                    hasher.write_u32(1);
                    hasher.write_u32(tr.start_weight_bps);
                    hasher.write_u32(tr.target_weight_bps);
                    hasher.write_u32(tr.elapsed_ms);
                    hasher.write_u32(tr.duration_ms);
                    hasher.write_u32(tr.curve.discriminant());
                }
                None => hasher.write_u32(0),
            }
        }

        // Muted set in deterministic BTreeSet order
        hasher.write_u64(self.runtime.muted_layers.len() as u64);
        for id in &self.runtime.muted_layers {
            hasher.write_u32(id.0);
        }

        hasher.finalize()
    }

    /// Alias for [`Self::state_digest`] matching [`PieParticipant::state_hash`].
    #[inline]
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

impl PieParticipant for AnimBlendLayerWeightGovernor {
    fn participant_name(&self) -> &'static str {
        "anim_blend_layer_weight_governor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.runtime.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.runtime = snapshot;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[inline]
#[must_use]
fn scale_bps(value_bps: u32, factor_bps: u32) -> u32 {
    if value_bps == 0 || factor_bps == 0 {
        return 0;
    }
    if factor_bps >= BLEND_LAYER_WEIGHT_BPS_MAX {
        return value_bps.min(BLEND_LAYER_WEIGHT_BPS_MAX);
    }
    ((u64::from(value_bps) * u64::from(factor_bps)) / u64::from(BLEND_LAYER_WEIGHT_BPS_SCALE))
        as u32
}

fn validate_config(config: &BlendLayerGovernorConfig) -> Result<(), BlendLayerGovernorError> {
    if config.max_layers == 0 {
        return Err(BlendLayerGovernorError::InvalidConfig(
            "max_layers must be > 0",
        ));
    }
    if config.max_step_dt_ms == 0 {
        return Err(BlendLayerGovernorError::InvalidConfig(
            "max_step_dt_ms must be > 0",
        ));
    }
    if config.silent_cull_threshold_bps > BLEND_LAYER_WEIGHT_BPS_MAX {
        return Err(BlendLayerGovernorError::InvalidConfig(
            "silent_cull_threshold_bps must be <= 10_000",
        ));
    }
    Ok(())
}

fn validate_layer_spec(spec: &BlendLayerSpec) -> Result<(), BlendLayerGovernorError> {
    if spec.initial_weight_bps > BLEND_LAYER_WEIGHT_BPS_MAX {
        return Err(BlendLayerGovernorError::InvalidWeightBps(
            spec.initial_weight_bps,
        ));
    }
    if spec.override_ducking_bps > BLEND_LAYER_WEIGHT_BPS_MAX {
        return Err(BlendLayerGovernorError::InvalidDuckingBps(
            spec.override_ducking_bps,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_evaluation_hits_exact_endpoints_and_monotonic_midpoints() {
        for curve in [
            BlendTransitionCurve::Linear,
            BlendTransitionCurve::SmoothStep,
            BlendTransitionCurve::EaseInQuad,
            BlendTransitionCurve::EaseOutQuad,
        ] {
            assert_eq!(evaluate_transition_curve_bps(curve, 0, 100), 0);
            assert_eq!(
                evaluate_transition_curve_bps(curve, 100, 100),
                BLEND_LAYER_WEIGHT_BPS_MAX
            );
            assert_eq!(
                evaluate_transition_curve_bps(curve, 250, 100),
                BLEND_LAYER_WEIGHT_BPS_MAX
            );

            let mut prev = 0;
            for t in 0..=100 {
                let v = evaluate_transition_curve_bps(curve, t, 100);
                assert!(v >= prev, "curve {curve:?} was not monotonic at t={t}");
                assert!(v <= BLEND_LAYER_WEIGHT_BPS_MAX);
                prev = v;
            }
        }

        assert_eq!(
            evaluate_transition_curve_bps(BlendTransitionCurve::SmoothStep, 50, 100),
            5_000
        );
        assert_eq!(
            evaluate_transition_curve_bps(BlendTransitionCurve::EaseInQuad, 50, 100),
            2_500
        );
        assert_eq!(
            evaluate_transition_curve_bps(BlendTransitionCurve::EaseOutQuad, 50, 100),
            7_500
        );
        assert_eq!(
            evaluate_transition_curve_bps(BlendTransitionCurve::Instant, 0, 100),
            BLEND_LAYER_WEIGHT_BPS_MAX
        );
    }

    #[test]
    fn validation_rejects_invalid_config_and_specs() {
        assert!(matches!(
            AnimBlendLayerWeightGovernor::new(BlendLayerGovernorConfig {
                max_layers: 0,
                ..Default::default()
            }),
            Err(BlendLayerGovernorError::InvalidConfig(_))
        ));
        assert!(matches!(
            AnimBlendLayerWeightGovernor::new(BlendLayerGovernorConfig {
                silent_cull_threshold_bps: 10_001,
                ..Default::default()
            }),
            Err(BlendLayerGovernorError::InvalidConfig(_))
        ));

        let mut gov =
            AnimBlendLayerWeightGovernor::new(BlendLayerGovernorConfig::default()).unwrap();
        let mut bad_spec = BlendLayerSpec::new(BlendLayerId(1), BlendLayerKind::Base, 0);
        bad_spec.initial_weight_bps = 10_001;
        assert!(matches!(
            gov.register_layer(bad_spec),
            Err(BlendLayerGovernorError::InvalidWeightBps(10_001))
        ));

        assert!(matches!(
            gov.step(0),
            Err(BlendLayerGovernorError::InvalidDtMs(0))
        ));
    }

    #[test]
    fn pie_participant_roundtrip_and_reset_have_zero_residue() {
        let cfg = BlendLayerGovernorConfig::default();
        let mut gov = AnimBlendLayerWeightGovernor::new(cfg.clone()).unwrap();
        gov.register_layer(BlendLayerSpec::new(
            BlendLayerId(1),
            BlendLayerKind::Base,
            0,
        ))
        .unwrap();
        gov.register_layer(BlendLayerSpec::new(
            BlendLayerId(2),
            BlendLayerKind::Override,
            10,
        ))
        .unwrap();
        gov.fade_in(BlendLayerId(2)).unwrap();
        gov.step(50).unwrap();

        let before = PieParticipant::state_hash(&gov);
        assert_eq!(before, gov.state_digest());

        gov.capture_pie_snapshot();
        gov.step(50).unwrap();
        gov.set_muted(BlendLayerId(1), true).unwrap();
        assert_ne!(PieParticipant::state_hash(&gov), before);

        gov.reset_pie_state();
        assert_eq!(gov.layer_count(), 0);
        assert_eq!(
            gov.state_digest(),
            AnimBlendLayerWeightGovernor::new(cfg)
                .unwrap()
                .state_digest()
        );

        gov.restore_pie_snapshot();
        assert_eq!(gov.participant_name(), "anim_blend_layer_weight_governor");
        assert_eq!(PieParticipant::state_hash(&gov), before);
        assert_eq!(gov.layer_count(), 2);
        assert!(!gov.is_muted(BlendLayerId(1)));
    }
}
