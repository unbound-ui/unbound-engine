use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for [`FacialBlendshapeChannelMixer::state_hash`].
pub const FACIAL_BLENDSHAPE_MIXER_HASH_DOMAIN: &[u8] =
    b"unbound.animation.facial_blendshape_channel_mixer.v1";

/// Basis-points scale (`10_000` == `100%`).
pub const FACIAL_WEIGHT_BPS_SCALE: u16 = 10_000;

const BPS_SCALE_U128: u128 = 10_000;
const MILLIS_PER_SEC_U128: u128 = 1_000;

/// Stable identifier for a facial blendshape channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FacialChannelId(pub u32);

/// Stable identifier for a mutually exclusive facial channel group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FacialMutexGroupId(pub u32);

/// Stable identifier for a facial animation source layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FacialLayerId(pub u32);

/// Semantic category of a facial blendshape source layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FacialLayerKind {
    /// Speech / dialogue viseme track.
    Viseme,
    /// Emotional expression track.
    Emotion,
    /// Eyelid blink / eye-closure override track.
    Blink,
    /// Subtle procedural micro-expression track.
    MicroExpression,
}

impl FacialLayerKind {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Viseme => 0,
            Self::Emotion => 1,
            Self::Blink => 2,
            Self::MicroExpression => 3,
        }
    }
}

/// How a source layer combines with lower-priority layers on the same channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FacialLayerBlendMode {
    /// Higher-priority active weights suppress lower-priority layers proportionally.
    Override,
    /// Saturating additive contribution scaled by remaining un-suppressed authority.
    Additive,
    /// Takes the maximum of accumulated weight and this layer's contribution.
    Max,
}

impl FacialLayerBlendMode {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Override => 0,
            Self::Additive => 1,
            Self::Max => 2,
        }
    }
}

/// Policy applied when the sum of channel weights in a mutex group exceeds its cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MutexSuppressionPolicy {
    /// Proportionally scales all channels in the group so their sum is `<= max_total_weight_bps`.
    Normalize,
    /// Allocates group budget from highest dominant layer priority down, suppressing lower tiers.
    PrioritySuppress,
}

impl MutexSuppressionPolicy {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Normalize => 0,
            Self::PrioritySuppress => 1,
        }
    }
}

/// Pure-integer capacity configuration for [`FacialBlendshapeChannelMixer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FacialMixerConfig {
    /// Maximum number of registered blendshape channels.
    pub max_channels: usize,
    /// Maximum number of registered source layers.
    pub max_layers: usize,
    /// Maximum number of registered mutex groups.
    pub max_mutex_groups: usize,
}

impl Default for FacialMixerConfig {
    fn default() -> Self {
        Self {
            max_channels: 128,
            max_layers: 32,
            max_mutex_groups: 32,
        }
    }
}

/// Definition of a mutually exclusive blendshape channel group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FacialMutexGroupSpec {
    pub id: FacialMutexGroupId,
    /// Maximum combined weight sum (`1..=10_000` bps) across all channels in this group.
    pub max_total_weight_bps: u16,
    /// Normalization or priority-suppression policy when group sum exceeds `max_total_weight_bps`.
    pub policy: MutexSuppressionPolicy,
}

/// Definition of a single facial blendshape channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FacialChannelSpec {
    pub id: FacialChannelId,
    /// Optional mutex group this channel participates in.
    pub mutex_group: Option<FacialMutexGroupId>,
    /// Per-channel maximum weight cap (`1..=10_000` bps).
    pub max_weight_bps: u16,
    /// Maximum upward slew rate in bps/sec (`0` means instantaneous rise).
    pub max_rise_rate_bps_per_sec: u32,
    /// Maximum downward slew rate in bps/sec (`0` means instantaneous fall).
    pub max_fall_rate_bps_per_sec: u32,
}

/// Definition of a facial blendshape source layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FacialLayerSpec {
    pub id: FacialLayerId,
    pub kind: FacialLayerKind,
    /// Higher numeric value means higher priority during override and mutex suppression.
    pub priority: u16,
    pub blend_mode: FacialLayerBlendMode,
    /// Initial/default global layer weight (`0..=10_000` bps).
    pub default_weight_bps: u16,
    /// Override suppression strength (`0..=10_000` bps) applied to lower-priority layers.
    pub override_suppression_bps: u16,
}

/// Per-channel diagnostic metrics produced on each solver step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FacialChannelDiagnostic {
    /// Combined weight across layers before channel cap clamping.
    pub raw_combined_bps: u16,
    /// Target weight after channel `max_weight_bps` clamping.
    pub clamped_target_bps: u16,
    /// Weight after pure-integer slew-rate smoothing (before mutex group solve).
    pub smoothed_bps: u16,
    /// Final emitted blendshape weight after mutex group solve (`0..=10_000` bps).
    pub final_bps: u16,
    /// Highest-priority active source layer driving this channel, if any.
    pub dominant_layer: Option<FacialLayerId>,
    /// Total lower-priority layer weight suppressed by higher-priority `Override` layers.
    pub suppressed_by_override_bps: u16,
    /// Weight reduction applied by mutex group normalization or priority suppression.
    pub suppressed_by_mutex_bps: u16,
    /// True when `raw_combined_bps` exceeded the channel's `max_weight_bps`.
    pub clamped_to_channel_max: bool,
    /// True when slew-rate limiting prevented reaching `clamped_target_bps` in one step.
    pub rate_limited: bool,
}

/// Per-mutex-group diagnostic metrics produced on each solver step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FacialMutexGroupDiagnostic {
    /// Sum of member channel weights before mutex group solve.
    pub pre_solve_sum_bps: u32,
    /// Sum of member channel weights after mutex group solve.
    pub post_solve_sum_bps: u32,
    /// Configured cap for this mutex group (`1..=10_000` bps).
    pub cap_bps: u16,
    /// True when normalization or priority suppression reduced at least one channel.
    pub suppressed: bool,
}

/// Complete deterministic output of a single [`FacialBlendshapeChannelMixer::step`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FacialMixStepOutput {
    /// Monotonic simulation step counter.
    pub tick: u64,
    /// Final normalized and clamped blendshape weight table keyed by [`FacialChannelId`].
    pub final_weights: BTreeMap<FacialChannelId, u16>,
    /// Per-channel override, clamping, rate-limiting, and mutex suppression diagnostics.
    pub channel_diagnostics: BTreeMap<FacialChannelId, FacialChannelDiagnostic>,
    /// Per-mutex-group pre/post solve totals and suppression flags.
    pub mutex_group_diagnostics: BTreeMap<FacialMutexGroupId, FacialMutexGroupDiagnostic>,
}

/// Error type for [`FacialBlendshapeChannelMixer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FacialMixerError {
    InvalidConfig(&'static str),
    CapacityExceeded(&'static str),
    DuplicateChannel(FacialChannelId),
    DuplicateLayer(FacialLayerId),
    DuplicateMutexGroup(FacialMutexGroupId),
    UnknownChannel(FacialChannelId),
    UnknownLayer(FacialLayerId),
    UnknownMutexGroup(FacialMutexGroupId),
    WeightOutOfRange {
        field: &'static str,
        value: u16,
        max: u16,
    },
}

impl fmt::Display for FacialMixerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid facial mixer config: {msg}"),
            Self::CapacityExceeded(msg) => write!(f, "facial mixer capacity exceeded: {msg}"),
            Self::DuplicateChannel(id) => write!(f, "duplicate facial channel id {}", id.0),
            Self::DuplicateLayer(id) => write!(f, "duplicate facial layer id {}", id.0),
            Self::DuplicateMutexGroup(id) => write!(f, "duplicate facial mutex group id {}", id.0),
            Self::UnknownChannel(id) => write!(f, "unknown facial channel id {}", id.0),
            Self::UnknownLayer(id) => write!(f, "unknown facial layer id {}", id.0),
            Self::UnknownMutexGroup(id) => write!(f, "unknown facial mutex group id {}", id.0),
            Self::WeightOutOfRange { field, value, max } => {
                write!(
                    f,
                    "weight out of range for {field}: {value} exceeds max {max}"
                )
            }
        }
    }
}

impl std::error::Error for FacialMixerError {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ChannelRuntimeState {
    smoothed_bps: u16,
    final_bps: u16,
    dominant_layer: Option<FacialLayerId>,
    dominant_priority: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FacialMixerRuntimeState {
    tick: u64,
    layer_weights_bps: BTreeMap<FacialLayerId, u16>,
    submitted_weights: BTreeMap<FacialLayerId, BTreeMap<FacialChannelId, u16>>,
    channels: BTreeMap<FacialChannelId, ChannelRuntimeState>,
}

/// Deterministic, pure-integer facial blendshape channel priority and normalization mixer.
///
/// Combines concurrent dialogue visemes, emotional layers, eyelid blink overrides, and
/// micro-expressions using `0..=10_000` basis-points integer arithmetic with deterministic
/// slew-rate smoothing and mutex-group normalization/suppression.
#[derive(Debug, Clone)]
pub struct FacialBlendshapeChannelMixer {
    config: FacialMixerConfig,
    mutex_groups: BTreeMap<FacialMutexGroupId, FacialMutexGroupSpec>,
    channels: BTreeMap<FacialChannelId, FacialChannelSpec>,
    layers: BTreeMap<FacialLayerId, FacialLayerSpec>,
    runtime: FacialMixerRuntimeState,
    pie_snapshot: Option<FacialMixerRuntimeState>,
}

impl FacialBlendshapeChannelMixer {
    /// Creates a new mixer with the given validated configuration.
    pub fn new(config: FacialMixerConfig) -> Result<Self, FacialMixerError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            mutex_groups: BTreeMap::new(),
            channels: BTreeMap::new(),
            layers: BTreeMap::new(),
            runtime: FacialMixerRuntimeState {
                tick: 0,
                layer_weights_bps: BTreeMap::new(),
                submitted_weights: BTreeMap::new(),
                channels: BTreeMap::new(),
            },
            pie_snapshot: None,
        })
    }

    /// Returns the immutable mixer configuration.
    #[inline]
    #[must_use]
    pub fn config(&self) -> &FacialMixerConfig {
        &self.config
    }

    /// Returns the current simulation tick count.
    #[inline]
    #[must_use]
    pub fn tick(&self) -> u64 {
        self.runtime.tick
    }

    /// Registers a mutually exclusive channel group.
    pub fn register_mutex_group(
        &mut self,
        spec: FacialMutexGroupSpec,
    ) -> Result<(), FacialMixerError> {
        if self.mutex_groups.contains_key(&spec.id) {
            return Err(FacialMixerError::DuplicateMutexGroup(spec.id));
        }
        if self.mutex_groups.len() >= self.config.max_mutex_groups {
            return Err(FacialMixerError::CapacityExceeded(
                "max_mutex_groups reached",
            ));
        }
        if spec.max_total_weight_bps == 0 || spec.max_total_weight_bps > FACIAL_WEIGHT_BPS_SCALE {
            return Err(FacialMixerError::WeightOutOfRange {
                field: "max_total_weight_bps",
                value: spec.max_total_weight_bps,
                max: FACIAL_WEIGHT_BPS_SCALE,
            });
        }
        self.mutex_groups.insert(spec.id, spec);
        Ok(())
    }

    /// Registers a facial blendshape channel.
    pub fn register_channel(&mut self, spec: FacialChannelSpec) -> Result<(), FacialMixerError> {
        if self.channels.contains_key(&spec.id) {
            return Err(FacialMixerError::DuplicateChannel(spec.id));
        }
        if self.channels.len() >= self.config.max_channels {
            return Err(FacialMixerError::CapacityExceeded("max_channels reached"));
        }
        if spec.max_weight_bps == 0 || spec.max_weight_bps > FACIAL_WEIGHT_BPS_SCALE {
            return Err(FacialMixerError::WeightOutOfRange {
                field: "max_weight_bps",
                value: spec.max_weight_bps,
                max: FACIAL_WEIGHT_BPS_SCALE,
            });
        }
        if let Some(group_id) = spec.mutex_group
            && !self.mutex_groups.contains_key(&group_id)
        {
            return Err(FacialMixerError::UnknownMutexGroup(group_id));
        }
        self.channels.insert(spec.id, spec);
        self.runtime
            .channels
            .insert(spec.id, ChannelRuntimeState::default());
        Ok(())
    }

    /// Registers a facial animation source layer.
    pub fn register_layer(&mut self, spec: FacialLayerSpec) -> Result<(), FacialMixerError> {
        if self.layers.contains_key(&spec.id) {
            return Err(FacialMixerError::DuplicateLayer(spec.id));
        }
        if self.layers.len() >= self.config.max_layers {
            return Err(FacialMixerError::CapacityExceeded("max_layers reached"));
        }
        if spec.default_weight_bps > FACIAL_WEIGHT_BPS_SCALE {
            return Err(FacialMixerError::WeightOutOfRange {
                field: "default_weight_bps",
                value: spec.default_weight_bps,
                max: FACIAL_WEIGHT_BPS_SCALE,
            });
        }
        if spec.override_suppression_bps > FACIAL_WEIGHT_BPS_SCALE {
            return Err(FacialMixerError::WeightOutOfRange {
                field: "override_suppression_bps",
                value: spec.override_suppression_bps,
                max: FACIAL_WEIGHT_BPS_SCALE,
            });
        }
        self.layers.insert(spec.id, spec);
        self.runtime
            .layer_weights_bps
            .insert(spec.id, spec.default_weight_bps);
        self.runtime
            .submitted_weights
            .insert(spec.id, BTreeMap::new());
        Ok(())
    }

    /// Sets the global runtime weight (`0..=10_000` bps) of a registered layer.
    pub fn set_layer_weight(
        &mut self,
        layer_id: FacialLayerId,
        weight_bps: u16,
    ) -> Result<(), FacialMixerError> {
        if !self.layers.contains_key(&layer_id) {
            return Err(FacialMixerError::UnknownLayer(layer_id));
        }
        if weight_bps > FACIAL_WEIGHT_BPS_SCALE {
            return Err(FacialMixerError::WeightOutOfRange {
                field: "layer_weight_bps",
                value: weight_bps,
                max: FACIAL_WEIGHT_BPS_SCALE,
            });
        }
        self.runtime.layer_weights_bps.insert(layer_id, weight_bps);
        Ok(())
    }

    /// Submits a target weight (`0..=10_000` bps) from a source layer for a channel.
    pub fn submit_layer_weight(
        &mut self,
        layer_id: FacialLayerId,
        channel_id: FacialChannelId,
        weight_bps: u16,
    ) -> Result<(), FacialMixerError> {
        if !self.layers.contains_key(&layer_id) {
            return Err(FacialMixerError::UnknownLayer(layer_id));
        }
        if !self.channels.contains_key(&channel_id) {
            return Err(FacialMixerError::UnknownChannel(channel_id));
        }
        if weight_bps > FACIAL_WEIGHT_BPS_SCALE {
            return Err(FacialMixerError::WeightOutOfRange {
                field: "submitted_weight_bps",
                value: weight_bps,
                max: FACIAL_WEIGHT_BPS_SCALE,
            });
        }
        let entries = self.runtime.submitted_weights.entry(layer_id).or_default();
        if weight_bps == 0 {
            entries.remove(&channel_id);
        } else {
            entries.insert(channel_id, weight_bps);
        }
        Ok(())
    }

    /// Submits a batch of channel weights for a single source layer.
    pub fn submit_layer_weights(
        &mut self,
        layer_id: FacialLayerId,
        weights: &[(FacialChannelId, u16)],
    ) -> Result<(), FacialMixerError> {
        if !self.layers.contains_key(&layer_id) {
            return Err(FacialMixerError::UnknownLayer(layer_id));
        }
        for &(channel_id, weight_bps) in weights {
            if !self.channels.contains_key(&channel_id) {
                return Err(FacialMixerError::UnknownChannel(channel_id));
            }
            if weight_bps > FACIAL_WEIGHT_BPS_SCALE {
                return Err(FacialMixerError::WeightOutOfRange {
                    field: "submitted_weight_bps",
                    value: weight_bps,
                    max: FACIAL_WEIGHT_BPS_SCALE,
                });
            }
        }
        let entries = self.runtime.submitted_weights.entry(layer_id).or_default();
        for &(channel_id, weight_bps) in weights {
            if weight_bps == 0 {
                entries.remove(&channel_id);
            } else {
                entries.insert(channel_id, weight_bps);
            }
        }
        Ok(())
    }

    /// Clears all submitted channel weights for a single source layer.
    pub fn clear_layer_weights(&mut self, layer_id: FacialLayerId) -> Result<(), FacialMixerError> {
        if !self.layers.contains_key(&layer_id) {
            return Err(FacialMixerError::UnknownLayer(layer_id));
        }
        if let Some(entries) = self.runtime.submitted_weights.get_mut(&layer_id) {
            entries.clear();
        }
        Ok(())
    }

    /// Returns the last solved final weight (`0..=10_000` bps) for a channel.
    #[must_use]
    pub fn final_weight(&self, channel_id: FacialChannelId) -> Option<u16> {
        self.runtime.channels.get(&channel_id).map(|c| c.final_bps)
    }

    /// Returns a snapshot map of all channels' last solved final weights.
    #[must_use]
    pub fn final_weights(&self) -> BTreeMap<FacialChannelId, u16> {
        self.runtime
            .channels
            .iter()
            .map(|(&id, state)| (id, state.final_bps))
            .collect()
    }

    /// Advances the mixer by `dt_ms` milliseconds using pure-integer arithmetic.
    ///
    /// Pipeline per step:
    /// 1. Aggregate layer weights per channel in deterministic priority order (`priority` desc,
    ///    `FacialLayerId` asc) with `Override` suppression of lower-priority layers.
    /// 2. Clamp per-channel targets to `max_weight_bps`.
    /// 3. Apply pure-integer rise/fall slew-rate smoothing.
    /// 4. Solve mutex groups via `Normalize` or `PrioritySuppress` so group totals never exceed
    ///    `max_total_weight_bps`.
    pub fn step(&mut self, dt_ms: u32) -> FacialMixStepOutput {
        self.runtime.tick = self.runtime.tick.saturating_add(1);

        // Sort layers deterministically: highest priority first, tie-break by ascending layer ID.
        let mut ordered_layers: Vec<FacialLayerSpec> = self.layers.values().copied().collect();
        ordered_layers.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));

        let mut channel_diagnostics: BTreeMap<FacialChannelId, FacialChannelDiagnostic> =
            BTreeMap::new();
        let mut group_members: BTreeMap<FacialMutexGroupId, Vec<FacialChannelId>> = BTreeMap::new();
        for &group_id in self.mutex_groups.keys() {
            group_members.insert(group_id, Vec::new());
        }

        // Phase 1–3: Layer aggregation, channel clamping, and slew-rate smoothing.
        for (&channel_id, channel_spec) in &self.channels {
            if let Some(group_id) = channel_spec.mutex_group
                && let Some(members) = group_members.get_mut(&group_id)
            {
                members.push(channel_id);
            }

            let mut remaining_authority_bps: u16 = FACIAL_WEIGHT_BPS_SCALE;
            let mut raw_combined_u32: u32 = 0;
            let mut suppressed_by_override_u32: u32 = 0;
            let mut dominant_layer: Option<FacialLayerId> = None;
            let mut dominant_priority: u16 = 0;

            for layer in &ordered_layers {
                let layer_weight_bps = self
                    .runtime
                    .layer_weights_bps
                    .get(&layer.id)
                    .copied()
                    .unwrap_or(0);
                if layer_weight_bps == 0 {
                    continue;
                }
                let submitted_bps = self
                    .runtime
                    .submitted_weights
                    .get(&layer.id)
                    .and_then(|map| map.get(&channel_id))
                    .copied()
                    .unwrap_or(0);
                if submitted_bps == 0 {
                    continue;
                }

                let effective_bps = scale_bps(submitted_bps, layer_weight_bps);
                if effective_bps == 0 {
                    continue;
                }

                let applied_bps = scale_bps(effective_bps, remaining_authority_bps);
                let suppressed_delta = effective_bps.saturating_sub(applied_bps);
                suppressed_by_override_u32 =
                    suppressed_by_override_u32.saturating_add(u32::from(suppressed_delta));

                if applied_bps > 0 && dominant_layer.is_none() {
                    dominant_layer = Some(layer.id);
                    dominant_priority = layer.priority;
                }

                match layer.blend_mode {
                    FacialLayerBlendMode::Override => {
                        raw_combined_u32 = raw_combined_u32.saturating_add(u32::from(applied_bps));
                        let suppress_strength =
                            scale_bps(effective_bps, layer.override_suppression_bps);
                        let pass_through =
                            FACIAL_WEIGHT_BPS_SCALE.saturating_sub(suppress_strength);
                        remaining_authority_bps = scale_bps(remaining_authority_bps, pass_through);
                    }
                    FacialLayerBlendMode::Additive => {
                        raw_combined_u32 = raw_combined_u32.saturating_add(u32::from(applied_bps));
                    }
                    FacialLayerBlendMode::Max => {
                        raw_combined_u32 = raw_combined_u32.max(u32::from(applied_bps));
                    }
                }
            }

            let raw_combined_bps = raw_combined_u32.min(u32::from(FACIAL_WEIGHT_BPS_SCALE)) as u16;
            let clamped_target_bps = raw_combined_bps.min(channel_spec.max_weight_bps);
            let clamped_to_channel_max = raw_combined_bps > channel_spec.max_weight_bps;

            let prev_smoothed = self
                .runtime
                .channels
                .get(&channel_id)
                .map_or(0, |s| s.smoothed_bps);

            let (smoothed_bps, rate_limited) = slew_step_bps(
                prev_smoothed,
                clamped_target_bps,
                dt_ms,
                channel_spec.max_rise_rate_bps_per_sec,
                channel_spec.max_fall_rate_bps_per_sec,
            );

            let state = self.runtime.channels.entry(channel_id).or_default();
            state.smoothed_bps = smoothed_bps;
            state.final_bps = smoothed_bps;
            state.dominant_layer = dominant_layer;
            state.dominant_priority = dominant_priority;

            channel_diagnostics.insert(
                channel_id,
                FacialChannelDiagnostic {
                    raw_combined_bps,
                    clamped_target_bps,
                    smoothed_bps,
                    final_bps: smoothed_bps,
                    dominant_layer,
                    suppressed_by_override_bps: suppressed_by_override_u32
                        .min(u32::from(FACIAL_WEIGHT_BPS_SCALE))
                        as u16,
                    suppressed_by_mutex_bps: 0,
                    clamped_to_channel_max,
                    rate_limited,
                },
            );
        }

        // Phase 4: Mutex group normalization / priority suppression.
        let mut mutex_group_diagnostics: BTreeMap<FacialMutexGroupId, FacialMutexGroupDiagnostic> =
            BTreeMap::new();

        for (&group_id, group_spec) in &self.mutex_groups {
            let members = group_members
                .get(&group_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let pre_solve_sum_bps: u32 = members
                .iter()
                .map(|ch_id| {
                    self.runtime
                        .channels
                        .get(ch_id)
                        .map_or(0, |s| u32::from(s.final_bps))
                })
                .fold(0_u32, u32::saturating_add);

            let cap = u32::from(group_spec.max_total_weight_bps);
            let mut suppressed = false;

            if pre_solve_sum_bps > cap {
                suppressed = true;
                match group_spec.policy {
                    MutexSuppressionPolicy::Normalize => {
                        for &ch_id in members {
                            if let Some(state) = self.runtime.channels.get_mut(&ch_id) {
                                let before = state.final_bps;
                                let after = scale_ratio_u16(before, cap, pre_solve_sum_bps);
                                state.final_bps = after;
                                if let Some(diag) = channel_diagnostics.get_mut(&ch_id) {
                                    diag.final_bps = after;
                                    diag.suppressed_by_mutex_bps = before.saturating_sub(after);
                                }
                            }
                        }
                    }
                    MutexSuppressionPolicy::PrioritySuppress => {
                        // Group active channels by dominant_priority descending.
                        let mut tiers: BTreeMap<u16, Vec<FacialChannelId>> = BTreeMap::new();
                        for &ch_id in members {
                            let prio = self
                                .runtime
                                .channels
                                .get(&ch_id)
                                .map_or(0, |s| s.dominant_priority);
                            tiers.entry(prio).or_default().push(ch_id);
                        }

                        let mut remaining_budget = cap;
                        for (_, tier_channels) in tiers.into_iter().rev() {
                            let tier_sum: u32 = tier_channels
                                .iter()
                                .map(|ch_id| {
                                    self.runtime
                                        .channels
                                        .get(ch_id)
                                        .map_or(0, |s| u32::from(s.final_bps))
                                })
                                .fold(0_u32, u32::saturating_add);

                            if tier_sum == 0 {
                                continue;
                            }

                            if tier_sum <= remaining_budget {
                                remaining_budget = remaining_budget.saturating_sub(tier_sum);
                            } else {
                                for &ch_id in &tier_channels {
                                    if let Some(state) = self.runtime.channels.get_mut(&ch_id) {
                                        let before = state.final_bps;
                                        let after = if remaining_budget == 0 {
                                            0
                                        } else {
                                            scale_ratio_u16(before, remaining_budget, tier_sum)
                                        };
                                        state.final_bps = after;
                                        if let Some(diag) = channel_diagnostics.get_mut(&ch_id) {
                                            diag.final_bps = after;
                                            diag.suppressed_by_mutex_bps =
                                                before.saturating_sub(after);
                                        }
                                    }
                                }
                                remaining_budget = 0;
                            }
                        }
                    }
                }
            }

            let post_solve_sum_bps: u32 = members
                .iter()
                .map(|ch_id| {
                    self.runtime
                        .channels
                        .get(ch_id)
                        .map_or(0, |s| u32::from(s.final_bps))
                })
                .fold(0_u32, u32::saturating_add);

            mutex_group_diagnostics.insert(
                group_id,
                FacialMutexGroupDiagnostic {
                    pre_solve_sum_bps,
                    post_solve_sum_bps,
                    cap_bps: group_spec.max_total_weight_bps,
                    suppressed,
                },
            );
        }

        let final_weights = self.final_weights();
        FacialMixStepOutput {
            tick: self.runtime.tick,
            final_weights,
            channel_diagnostics,
            mutex_group_diagnostics,
        }
    }

    /// Computes a domain-separated BLAKE3 state hash covering configuration, topology, and runtime state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(FACIAL_BLENDSHAPE_MIXER_HASH_DOMAIN);
        hasher.write_u64(self.config.max_channels as u64);
        hasher.write_u64(self.config.max_layers as u64);
        hasher.write_u64(self.config.max_mutex_groups as u64);

        hasher.write_u64(self.mutex_groups.len() as u64);
        for (&id, spec) in &self.mutex_groups {
            hasher.write_u32(id.0);
            hasher.write_u32(u32::from(spec.max_total_weight_bps));
            hasher.write_u32(spec.policy.discriminant());
        }

        hasher.write_u64(self.channels.len() as u64);
        for (&id, spec) in &self.channels {
            hasher.write_u32(id.0);
            match spec.mutex_group {
                Some(gid) => {
                    hasher.write_u32(1);
                    hasher.write_u32(gid.0);
                }
                None => {
                    hasher.write_u32(0);
                }
            }
            hasher.write_u32(u32::from(spec.max_weight_bps));
            hasher.write_u32(spec.max_rise_rate_bps_per_sec);
            hasher.write_u32(spec.max_fall_rate_bps_per_sec);
        }

        hasher.write_u64(self.layers.len() as u64);
        for (&id, spec) in &self.layers {
            hasher.write_u32(id.0);
            hasher.write_u32(spec.kind.discriminant());
            hasher.write_u32(u32::from(spec.priority));
            hasher.write_u32(spec.blend_mode.discriminant());
            hasher.write_u32(u32::from(spec.default_weight_bps));
            hasher.write_u32(u32::from(spec.override_suppression_bps));
        }

        hasher.write_u64(self.runtime.tick);

        hasher.write_u64(self.runtime.layer_weights_bps.len() as u64);
        for (&layer_id, &weight_bps) in &self.runtime.layer_weights_bps {
            hasher.write_u32(layer_id.0);
            hasher.write_u32(u32::from(weight_bps));
        }

        hasher.write_u64(self.runtime.submitted_weights.len() as u64);
        for (&layer_id, channel_map) in &self.runtime.submitted_weights {
            hasher.write_u32(layer_id.0);
            hasher.write_u64(channel_map.len() as u64);
            for (&channel_id, &weight_bps) in channel_map {
                hasher.write_u32(channel_id.0);
                hasher.write_u32(u32::from(weight_bps));
            }
        }

        hasher.write_u64(self.runtime.channels.len() as u64);
        for (&channel_id, state) in &self.runtime.channels {
            hasher.write_u32(channel_id.0);
            hasher.write_u32(u32::from(state.smoothed_bps));
            hasher.write_u32(u32::from(state.final_bps));
            match state.dominant_layer {
                Some(lid) => {
                    hasher.write_u32(1);
                    hasher.write_u32(lid.0);
                }
                None => {
                    hasher.write_u32(0);
                }
            }
            hasher.write_u32(u32::from(state.dominant_priority));
        }

        hasher.finalize()
    }

    /// Resets all mutable runtime weights and solver history while preserving registered topology.
    pub fn reset_for_pie(&mut self) {
        self.runtime.tick = 0;
        self.runtime.layer_weights_bps.clear();
        self.runtime.submitted_weights.clear();
        for (&layer_id, spec) in &self.layers {
            self.runtime
                .layer_weights_bps
                .insert(layer_id, spec.default_weight_bps);
            self.runtime
                .submitted_weights
                .insert(layer_id, BTreeMap::new());
        }
        for state in self.runtime.channels.values_mut() {
            *state = ChannelRuntimeState::default();
        }
    }
}

impl PieParticipant for FacialBlendshapeChannelMixer {
    fn participant_name(&self) -> &'static str {
        "facial_blendshape_channel_mixer"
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
        Self::state_hash(self)
    }
}

fn validate_config(config: &FacialMixerConfig) -> Result<(), FacialMixerError> {
    if config.max_channels == 0 {
        return Err(FacialMixerError::InvalidConfig("max_channels must be > 0"));
    }
    if config.max_layers == 0 {
        return Err(FacialMixerError::InvalidConfig("max_layers must be > 0"));
    }
    if config.max_mutex_groups == 0 {
        return Err(FacialMixerError::InvalidConfig(
            "max_mutex_groups must be > 0",
        ));
    }
    Ok(())
}

/// Computes `floor(a * b / 10_000)` in `u128` without overflow.
#[inline]
#[must_use]
fn scale_bps(a: u16, b: u16) -> u16 {
    let prod = u128::from(a).saturating_mul(u128::from(b));
    let scaled = prod / BPS_SCALE_U128;
    scaled.min(BPS_SCALE_U128) as u16
}

/// Computes `floor(value * numerator / denominator)` in `u128` without overflow or divide-by-zero.
#[inline]
#[must_use]
fn scale_ratio_u16(value: u16, numerator: u32, denominator: u32) -> u16 {
    if denominator == 0 || numerator == 0 || value == 0 {
        return 0;
    }
    let prod = u128::from(value).saturating_mul(u128::from(numerator));
    let scaled = prod / u128::from(denominator);
    scaled.min(BPS_SCALE_U128) as u16
}

/// Pure-integer slew-rate limiter moving `current` toward `target` over `dt_ms`.
#[inline]
#[must_use]
fn slew_step_bps(
    current: u16,
    target: u16,
    dt_ms: u32,
    max_rise_rate_bps_per_sec: u32,
    max_fall_rate_bps_per_sec: u32,
) -> (u16, bool) {
    if target == current {
        return (current, false);
    }
    if target > current {
        if max_rise_rate_bps_per_sec == 0 {
            return (target, false);
        }
        let max_delta = (u128::from(max_rise_rate_bps_per_sec).saturating_mul(u128::from(dt_ms))
            / MILLIS_PER_SEC_U128)
            .min(BPS_SCALE_U128) as u16;
        let next = current.saturating_add(max_delta).min(target);
        (next, next < target)
    } else {
        if max_fall_rate_bps_per_sec == 0 {
            return (target, false);
        }
        let max_delta = (u128::from(max_fall_rate_bps_per_sec).saturating_mul(u128::from(dt_ms))
            / MILLIS_PER_SEC_U128)
            .min(BPS_SCALE_U128) as u16;
        let next = current.saturating_sub(max_delta).max(target);
        (next, next > target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_mixer() -> FacialBlendshapeChannelMixer {
        let mut mixer =
            FacialBlendshapeChannelMixer::new(FacialMixerConfig::default()).expect("valid config");
        mixer
            .register_mutex_group(FacialMutexGroupSpec {
                id: FacialMutexGroupId(1),
                max_total_weight_bps: 10_000,
                policy: MutexSuppressionPolicy::Normalize,
            })
            .expect("register mouth group");
        mixer
            .register_channel(FacialChannelSpec {
                id: FacialChannelId(10),
                mutex_group: Some(FacialMutexGroupId(1)),
                max_weight_bps: 10_000,
                max_rise_rate_bps_per_sec: 0,
                max_fall_rate_bps_per_sec: 0,
            })
            .expect("register jaw_open");
        mixer
            .register_channel(FacialChannelSpec {
                id: FacialChannelId(11),
                mutex_group: Some(FacialMutexGroupId(1)),
                max_weight_bps: 8_000,
                max_rise_rate_bps_per_sec: 0,
                max_fall_rate_bps_per_sec: 0,
            })
            .expect("register mouth_smile");
        mixer
            .register_layer(FacialLayerSpec {
                id: FacialLayerId(1),
                kind: FacialLayerKind::Emotion,
                priority: 10,
                blend_mode: FacialLayerBlendMode::Override,
                default_weight_bps: 10_000,
                override_suppression_bps: 10_000,
            })
            .expect("register emotion layer");
        mixer
            .register_layer(FacialLayerSpec {
                id: FacialLayerId(2),
                kind: FacialLayerKind::Viseme,
                priority: 20,
                blend_mode: FacialLayerBlendMode::Override,
                default_weight_bps: 10_000,
                override_suppression_bps: 10_000,
            })
            .expect("register viseme layer");
        mixer
    }

    #[test]
    fn config_and_registration_validation_rejects_invalid_inputs() {
        assert_eq!(
            FacialBlendshapeChannelMixer::new(FacialMixerConfig {
                max_channels: 0,
                ..FacialMixerConfig::default()
            })
            .unwrap_err(),
            FacialMixerError::InvalidConfig("max_channels must be > 0")
        );

        let mut mixer = FacialBlendshapeChannelMixer::new(FacialMixerConfig {
            max_channels: 1,
            max_layers: 1,
            max_mutex_groups: 1,
        })
        .expect("valid");

        assert_eq!(
            mixer.register_channel(FacialChannelSpec {
                id: FacialChannelId(1),
                mutex_group: Some(FacialMutexGroupId(99)),
                max_weight_bps: 5_000,
                max_rise_rate_bps_per_sec: 0,
                max_fall_rate_bps_per_sec: 0,
            }),
            Err(FacialMixerError::UnknownMutexGroup(FacialMutexGroupId(99)))
        );

        assert!(matches!(
            mixer.register_mutex_group(FacialMutexGroupSpec {
                id: FacialMutexGroupId(1),
                max_total_weight_bps: 10_001,
                policy: MutexSuppressionPolicy::Normalize,
            }),
            Err(FacialMixerError::WeightOutOfRange { .. })
        ));

        mixer
            .register_mutex_group(FacialMutexGroupSpec {
                id: FacialMutexGroupId(1),
                max_total_weight_bps: 10_000,
                policy: MutexSuppressionPolicy::Normalize,
            })
            .expect("group 1");
        assert_eq!(
            mixer.register_mutex_group(FacialMutexGroupSpec {
                id: FacialMutexGroupId(2),
                max_total_weight_bps: 10_000,
                policy: MutexSuppressionPolicy::Normalize,
            }),
            Err(FacialMixerError::CapacityExceeded(
                "max_mutex_groups reached"
            ))
        );
    }

    #[test]
    fn higher_priority_override_layer_suppresses_lower_priority_layer() {
        let mut mixer = basic_mixer();
        // Emotion layer requests 8000 bps on jaw_open; Viseme layer (higher priority) requests 6000 bps.
        mixer
            .submit_layer_weight(FacialLayerId(1), FacialChannelId(10), 8_000)
            .expect("submit emotion");
        mixer
            .submit_layer_weight(FacialLayerId(2), FacialChannelId(10), 6_000)
            .expect("submit viseme");

        let out = mixer.step(16);
        // Viseme contributes 6000 and leaves 4000 authority; Emotion contributes 8000 * 0.4 = 3200.
        // Total = 9200 bps, suppressed_by_override = 8000 - 3200 = 4800 bps.
        assert_eq!(out.final_weights.get(&FacialChannelId(10)), Some(&9_200));
        let diag = out
            .channel_diagnostics
            .get(&FacialChannelId(10))
            .expect("diag");
        assert_eq!(diag.dominant_layer, Some(FacialLayerId(2)));
        assert_eq!(diag.suppressed_by_override_bps, 4_800);
        assert!(!diag.clamped_to_channel_max);
    }

    #[test]
    fn channel_cap_and_integer_slew_rate_smoothing_converge_without_overshoot() {
        let mut mixer =
            FacialBlendshapeChannelMixer::new(FacialMixerConfig::default()).expect("valid");
        mixer
            .register_channel(FacialChannelSpec {
                id: FacialChannelId(1),
                mutex_group: None,
                max_weight_bps: 7_500,
                max_rise_rate_bps_per_sec: 5_000, // 500 bps per 100ms
                max_fall_rate_bps_per_sec: 10_000, // 1000 bps per 100ms
            })
            .expect("register blink");
        mixer
            .register_layer(FacialLayerSpec {
                id: FacialLayerId(1),
                kind: FacialLayerKind::Blink,
                priority: 50,
                blend_mode: FacialLayerBlendMode::Override,
                default_weight_bps: 10_000,
                override_suppression_bps: 10_000,
            })
            .expect("register blink layer");

        mixer
            .submit_layer_weight(FacialLayerId(1), FacialChannelId(1), 9_000)
            .expect("submit 9000");

        // dt_ms = 0 holds current value (0) and marks rate_limited.
        let step0 = mixer.step(0);
        assert_eq!(step0.final_weights.get(&FacialChannelId(1)), Some(&0));
        assert!(
            step0
                .channel_diagnostics
                .get(&FacialChannelId(1))
                .expect("d")
                .clamped_to_channel_max
        );
        assert!(
            step0
                .channel_diagnostics
                .get(&FacialChannelId(1))
                .expect("d")
                .rate_limited
        );

        // 100ms rises by 500 bps.
        let step1 = mixer.step(100);
        assert_eq!(step1.final_weights.get(&FacialChannelId(1)), Some(&500));

        // 2000ms rises straight to clamped cap 7500 without overshoot.
        let step2 = mixer.step(2_000);
        assert_eq!(step2.final_weights.get(&FacialChannelId(1)), Some(&7_500));
        assert!(
            !step2
                .channel_diagnostics
                .get(&FacialChannelId(1))
                .expect("d")
                .rate_limited
        );

        // Clear target -> fall rate 10000 bps/s => 250ms drops 2500 bps to 5000.
        mixer
            .clear_layer_weights(FacialLayerId(1))
            .expect("clear layer");
        let step3 = mixer.step(250);
        assert_eq!(step3.final_weights.get(&FacialChannelId(1)), Some(&5_000));
        assert!(
            step3
                .channel_diagnostics
                .get(&FacialChannelId(1))
                .expect("d")
                .rate_limited
        );
    }

    #[test]
    fn mutex_group_normalize_and_priority_suppress_enforce_group_cap() {
        // Normalize policy
        let mut mixer = basic_mixer();
        mixer
            .submit_layer_weight(FacialLayerId(2), FacialChannelId(10), 8_000)
            .expect("submit ch10");
        mixer
            .submit_layer_weight(FacialLayerId(1), FacialChannelId(11), 8_000)
            .expect("submit ch11");
        let out = mixer.step(16);
        assert_eq!(out.final_weights.get(&FacialChannelId(10)), Some(&5_000));
        assert_eq!(out.final_weights.get(&FacialChannelId(11)), Some(&5_000));
        let gdiag = out
            .mutex_group_diagnostics
            .get(&FacialMutexGroupId(1))
            .expect("gdiag");
        assert_eq!(gdiag.pre_solve_sum_bps, 16_000);
        assert_eq!(gdiag.post_solve_sum_bps, 10_000);
        assert!(gdiag.suppressed);

        // PrioritySuppress policy: higher-priority Viseme (ch10 = 8000) keeps full 8000,
        // lower-priority Emotion (ch11 = 8000) is suppressed to remaining 2000.
        let mut prio_mixer =
            FacialBlendshapeChannelMixer::new(FacialMixerConfig::default()).expect("valid");
        prio_mixer
            .register_mutex_group(FacialMutexGroupSpec {
                id: FacialMutexGroupId(1),
                max_total_weight_bps: 10_000,
                policy: MutexSuppressionPolicy::PrioritySuppress,
            })
            .expect("group");
        prio_mixer
            .register_channel(FacialChannelSpec {
                id: FacialChannelId(10),
                mutex_group: Some(FacialMutexGroupId(1)),
                max_weight_bps: 10_000,
                max_rise_rate_bps_per_sec: 0,
                max_fall_rate_bps_per_sec: 0,
            })
            .expect("ch10");
        prio_mixer
            .register_channel(FacialChannelSpec {
                id: FacialChannelId(11),
                mutex_group: Some(FacialMutexGroupId(1)),
                max_weight_bps: 10_000,
                max_rise_rate_bps_per_sec: 0,
                max_fall_rate_bps_per_sec: 0,
            })
            .expect("ch11");
        prio_mixer
            .register_layer(FacialLayerSpec {
                id: FacialLayerId(1),
                kind: FacialLayerKind::Emotion,
                priority: 10,
                blend_mode: FacialLayerBlendMode::Override,
                default_weight_bps: 10_000,
                override_suppression_bps: 10_000,
            })
            .expect("emotion");
        prio_mixer
            .register_layer(FacialLayerSpec {
                id: FacialLayerId(2),
                kind: FacialLayerKind::Viseme,
                priority: 30,
                blend_mode: FacialLayerBlendMode::Override,
                default_weight_bps: 10_000,
                override_suppression_bps: 10_000,
            })
            .expect("viseme");

        prio_mixer
            .submit_layer_weight(FacialLayerId(2), FacialChannelId(10), 8_000)
            .expect("submit ch10");
        prio_mixer
            .submit_layer_weight(FacialLayerId(1), FacialChannelId(11), 8_000)
            .expect("submit ch11");

        let pout = prio_mixer.step(16);
        assert_eq!(pout.final_weights.get(&FacialChannelId(10)), Some(&8_000));
        assert_eq!(pout.final_weights.get(&FacialChannelId(11)), Some(&2_000));
        assert_eq!(
            pout.channel_diagnostics
                .get(&FacialChannelId(11))
                .expect("d11")
                .suppressed_by_mutex_bps,
            6_000
        );
    }

    #[test]
    fn submission_order_independence_and_state_hash_determinism() {
        let mut a = basic_mixer();
        a.submit_layer_weight(FacialLayerId(1), FacialChannelId(10), 4_500)
            .expect("a1");
        a.submit_layer_weight(FacialLayerId(2), FacialChannelId(10), 6_000)
            .expect("a2");
        a.submit_layer_weight(FacialLayerId(1), FacialChannelId(11), 7_000)
            .expect("a3");
        let out_a = a.step(16);

        let mut b = basic_mixer();
        b.submit_layer_weight(FacialLayerId(1), FacialChannelId(11), 7_000)
            .expect("b1");
        b.submit_layer_weight(FacialLayerId(2), FacialChannelId(10), 6_000)
            .expect("b2");
        b.submit_layer_weight(FacialLayerId(1), FacialChannelId(10), 4_500)
            .expect("b3");
        let out_b = b.step(16);

        assert_eq!(out_a, out_b);
        assert_eq!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn pie_participant_snapshot_reset_and_restore_have_zero_residue() {
        let mut mixer = basic_mixer();
        assert_eq!(mixer.participant_name(), "facial_blendshape_channel_mixer");

        let initial_hash = PieParticipant::state_hash(&mixer);
        mixer
            .submit_layer_weight(FacialLayerId(1), FacialChannelId(11), 4_000)
            .expect("pre-pie submit");
        mixer.step(16);
        let pre_pie_hash = PieParticipant::state_hash(&mixer);
        assert_ne!(pre_pie_hash, initial_hash);

        mixer.capture_pie_snapshot();
        mixer
            .set_layer_weight(FacialLayerId(1), 5_000)
            .expect("mutate layer weight");
        mixer
            .submit_layer_weight(FacialLayerId(2), FacialChannelId(10), 9_000)
            .expect("mutate viseme");
        mixer.step(33);
        assert_ne!(PieParticipant::state_hash(&mixer), pre_pie_hash);

        mixer.reset_pie_state();
        assert_eq!(PieParticipant::state_hash(&mixer), initial_hash);
        assert_eq!(mixer.tick(), 0);

        mixer.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&mixer), pre_pie_hash);
        assert_eq!(mixer.tick(), 1);
        assert_eq!(mixer.final_weight(FacialChannelId(11)), Some(4_000));
    }
}
