use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const MIN_BUS_GAIN_DB: f32 = -96.0;
pub const MAX_BUS_GAIN_DB: f32 = 24.0;
pub const DEFAULT_BUS_GAIN_DB: f32 = 0.0;

pub const MIN_FILTER_CUTOFF_HZ: f32 = 20.0;
pub const MAX_LPF_FREQ_HZ: f32 = 22_000.0;
pub const MAX_HPF_FREQ_HZ: f32 = 20_000.0;
pub const DEFAULT_LPF_FREQ_HZ: f32 = MAX_LPF_FREQ_HZ;
pub const DEFAULT_HPF_FREQ_HZ: f32 = MIN_FILTER_CUTOFF_HZ;

const STATE_HASH_DOMAIN: &[u8] = b"unbound-engine-audio::mixer_snapshot::v1";
const EXPONENTIAL_CURVE_K: f32 = 4.0;

#[inline]
fn normalize_zero(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[inline]
fn sanitize_finite_clamp(value: f32, default: f32, min: f32, max: f32) -> f32 {
    let clamped = if value.is_finite() {
        value.clamp(min, max)
    } else {
        default.clamp(min, max)
    };
    normalize_zero(clamped)
}

#[inline]
fn lerp_f32(a: f32, b: f32, t: f32) -> f32 {
    let t = sanitize_finite_clamp(t, 0.0, 0.0, 1.0);
    if t <= 0.0 {
        normalize_zero(a)
    } else if t >= 1.0 {
        normalize_zero(b)
    } else {
        normalize_zero(a + (b - a) * t)
    }
}

/// Converts decibels in `[MIN_BUS_GAIN_DB, MAX_BUS_GAIN_DB]` to a deterministic linear gain.
#[must_use]
pub fn db_to_linear(db: f32) -> f32 {
    let safe_db = sanitize_finite_clamp(db, MIN_BUS_GAIN_DB, MIN_BUS_GAIN_DB, MAX_BUS_GAIN_DB);
    if safe_db <= MIN_BUS_GAIN_DB {
        return 0.0;
    }
    let linear = 10.0_f32.powf(safe_db / 20.0);
    if linear.is_finite() && linear > 0.0 {
        linear
    } else {
        0.0
    }
}

/// Converts a linear gain to decibels clamped to `[MIN_BUS_GAIN_DB, MAX_BUS_GAIN_DB]`.
#[must_use]
pub fn linear_to_db(linear: f32) -> f32 {
    if !linear.is_finite() || linear <= 0.0 {
        return MIN_BUS_GAIN_DB;
    }
    let db = 20.0 * linear.log10();
    sanitize_finite_clamp(db, MIN_BUS_GAIN_DB, MIN_BUS_GAIN_DB, MAX_BUS_GAIN_DB)
}

/// Deterministic easing curve for fixed-tick mixer snapshot transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum TransitionCurve {
    #[default]
    Linear,
    SmoothStep,
    Exponential,
}

impl TransitionCurve {
    #[must_use]
    pub const fn tag(self) -> u32 {
        match self {
            Self::Linear => 0,
            Self::SmoothStep => 1,
            Self::Exponential => 2,
        }
    }

    /// Evaluates the easing curve for normalized progress in `[0.0, 1.0]`.
    /// Non-finite inputs are deterministically clamped to `0.0`.
    #[must_use]
    pub fn evaluate(self, progress: f32) -> f32 {
        let t = sanitize_finite_clamp(progress, 0.0, 0.0, 1.0);
        if t <= 0.0 {
            return 0.0;
        }
        if t >= 1.0 {
            return 1.0;
        }
        let shaped = match self {
            Self::Linear => t,
            Self::SmoothStep => t * t * (3.0 - 2.0 * t),
            Self::Exponential => {
                let denom = 1.0 - (-EXPONENTIAL_CURVE_K).exp();
                let numer = 1.0 - (-EXPONENTIAL_CURVE_K * t).exp();
                numer / denom
            }
        };
        sanitize_finite_clamp(shaped, 0.0, 0.0, 1.0)
    }
}

/// Blending behavior when stacking a snapshot above lower-priority layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SnapshotBlendMode {
    /// Blends overridden bus parameters with normalized weights within the same priority tier.
    #[default]
    Weighted,
    /// Treats unspecified bus parameters as resetting toward the base bus state according to layer weight.
    Exclusive,
}

impl SnapshotBlendMode {
    #[must_use]
    pub const fn tag(self) -> u32 {
        match self {
            Self::Weighted => 0,
            Self::Exclusive => 1,
        }
    }
}

/// Built-in scene mixer snapshot presets for common gameplay states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SceneMixerPreset {
    Gameplay,
    PauseMenu,
    Underwater,
    Stealth,
    Combat,
    Cutscene,
}

impl SceneMixerPreset {
    pub const ALL: [Self; 6] = [
        Self::Gameplay,
        Self::PauseMenu,
        Self::Underwater,
        Self::Stealth,
        Self::Combat,
        Self::Cutscene,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gameplay => "gameplay",
            Self::PauseMenu => "pause_menu",
            Self::Underwater => "underwater",
            Self::Stealth => "stealth",
            Self::Combat => "combat",
            Self::Cutscene => "cutscene",
        }
    }

    #[must_use]
    pub const fn default_priority(self) -> i32 {
        match self {
            Self::Gameplay => 0,
            Self::Stealth => 10,
            Self::Combat => 20,
            Self::Underwater => 30,
            Self::Cutscene => 40,
            Self::PauseMenu => 50,
        }
    }

    #[must_use]
    pub fn build(self) -> NamedMixerSnapshot {
        match self {
            Self::Gameplay => NamedMixerSnapshot::new(self.name(), self.default_priority())
                .with_bus_override("bgm", SnapshotBusOverride::new().with_gain_db(0.0))
                .with_bus_override("sfx", SnapshotBusOverride::new().with_gain_db(0.0))
                .with_bus_override("voice", SnapshotBusOverride::new().with_gain_db(0.0))
                .with_bus_override("ui", SnapshotBusOverride::new().with_gain_db(0.0)),
            Self::PauseMenu => NamedMixerSnapshot::new(self.name(), self.default_priority())
                .with_bus_override(
                    "bgm",
                    SnapshotBusOverride::new()
                        .with_gain_db(-10.0)
                        .with_lpf_cutoff_hz(1_800.0)
                        .with_aux_send("reverb", 0.25),
                )
                .with_bus_override(
                    "sfx",
                    SnapshotBusOverride::new()
                        .with_gain_db(-24.0)
                        .with_muted(true)
                        .with_lpf_cutoff_hz(900.0),
                )
                .with_bus_override("ui", SnapshotBusOverride::new().with_gain_db(0.0)),
            Self::Underwater => NamedMixerSnapshot::new(self.name(), self.default_priority())
                .with_bus_override(
                    "bgm",
                    SnapshotBusOverride::new()
                        .with_gain_db(-4.0)
                        .with_lpf_cutoff_hz(650.0)
                        .with_hpf_cutoff_hz(60.0)
                        .with_aux_send("reverb", 0.75),
                )
                .with_bus_override(
                    "sfx",
                    SnapshotBusOverride::new()
                        .with_gain_db(-6.0)
                        .with_lpf_cutoff_hz(520.0)
                        .with_hpf_cutoff_hz(80.0)
                        .with_aux_send("reverb", 0.85),
                )
                .with_bus_override(
                    "voice",
                    SnapshotBusOverride::new()
                        .with_gain_db(-3.0)
                        .with_lpf_cutoff_hz(1_100.0)
                        .with_aux_send("reverb", 0.6),
                ),
            Self::Stealth => NamedMixerSnapshot::new(self.name(), self.default_priority())
                .with_bus_override(
                    "bgm",
                    SnapshotBusOverride::new()
                        .with_gain_db(-8.0)
                        .with_lpf_cutoff_hz(4_500.0),
                )
                .with_bus_override(
                    "sfx",
                    SnapshotBusOverride::new()
                        .with_gain_db(2.0)
                        .with_hpf_cutoff_hz(120.0),
                )
                .with_ducking_rule(
                    SceneDuckingRule::new("sfx", "bgm", -6.0)
                        .with_threshold(0.25)
                        .with_attack_release_ticks(4, 18),
                ),
            Self::Combat => NamedMixerSnapshot::new(self.name(), self.default_priority())
                .with_bus_override("bgm", SnapshotBusOverride::new().with_gain_db(1.5))
                .with_bus_override("sfx", SnapshotBusOverride::new().with_gain_db(1.0))
                .with_ducking_rule(
                    SceneDuckingRule::new("voice", "bgm", -9.0)
                        .with_lpf_cutoff_hz(3_200.0)
                        .with_threshold(0.2)
                        .with_attack_release_ticks(3, 15),
                )
                .with_ducking_rule(
                    SceneDuckingRule::new("voice", "sfx", -5.0)
                        .with_threshold(0.2)
                        .with_attack_release_ticks(3, 12),
                ),
            Self::Cutscene => NamedMixerSnapshot::new(self.name(), self.default_priority())
                .with_bus_override(
                    "bgm",
                    SnapshotBusOverride::new()
                        .with_gain_db(-3.0)
                        .with_lpf_cutoff_hz(16_000.0),
                )
                .with_bus_override("sfx", SnapshotBusOverride::new().with_gain_db(-6.0))
                .with_bus_override("voice", SnapshotBusOverride::new().with_gain_db(2.0))
                .with_ducking_rule(
                    SceneDuckingRule::new("voice", "bgm", -12.0)
                        .with_lpf_cutoff_hz(2_400.0)
                        .with_threshold(0.15)
                        .with_attack_release_ticks(2, 20),
                )
                .with_ducking_rule(
                    SceneDuckingRule::new("voice", "sfx", -10.0)
                        .with_threshold(0.15)
                        .with_attack_release_ticks(2, 16),
                ),
        }
    }
}

/// Baseline parameter set for an audio bus.
#[derive(Debug, Clone, PartialEq)]
pub struct BusMixParams {
    pub gain_db: f32,
    pub muted: bool,
    pub lpf_cutoff_hz: f32,
    pub hpf_cutoff_hz: f32,
    pub aux_sends: BTreeMap<String, f32>,
}

impl Default for BusMixParams {
    fn default() -> Self {
        Self {
            gain_db: DEFAULT_BUS_GAIN_DB,
            muted: false,
            lpf_cutoff_hz: DEFAULT_LPF_FREQ_HZ,
            hpf_cutoff_hz: DEFAULT_HPF_FREQ_HZ,
            aux_sends: BTreeMap::new(),
        }
    }
}

impl BusMixParams {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_gain_db(mut self, gain_db: f32) -> Self {
        self.gain_db = sanitize_finite_clamp(
            gain_db,
            DEFAULT_BUS_GAIN_DB,
            MIN_BUS_GAIN_DB,
            MAX_BUS_GAIN_DB,
        );
        self
    }

    #[must_use]
    pub const fn with_muted(mut self, muted: bool) -> Self {
        self.muted = muted;
        self
    }

    #[must_use]
    pub fn with_lpf_cutoff_hz(mut self, cutoff_hz: f32) -> Self {
        self.lpf_cutoff_hz = sanitize_finite_clamp(
            cutoff_hz,
            DEFAULT_LPF_FREQ_HZ,
            MIN_FILTER_CUTOFF_HZ,
            MAX_LPF_FREQ_HZ,
        );
        self
    }

    #[must_use]
    pub fn with_hpf_cutoff_hz(mut self, cutoff_hz: f32) -> Self {
        self.hpf_cutoff_hz = sanitize_finite_clamp(
            cutoff_hz,
            DEFAULT_HPF_FREQ_HZ,
            MIN_FILTER_CUTOFF_HZ,
            MAX_HPF_FREQ_HZ,
        );
        self
    }

    #[must_use]
    pub fn with_aux_send(mut self, send_name: impl Into<String>, level: f32) -> Self {
        let safe_level = sanitize_finite_clamp(level, 0.0, 0.0, 1.0);
        self.aux_sends.insert(send_name.into(), safe_level);
        self
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        let mut aux_sends = BTreeMap::new();
        for (name, &level) in &self.aux_sends {
            aux_sends.insert(name.clone(), sanitize_finite_clamp(level, 0.0, 0.0, 1.0));
        }
        Self {
            gain_db: sanitize_finite_clamp(
                self.gain_db,
                DEFAULT_BUS_GAIN_DB,
                MIN_BUS_GAIN_DB,
                MAX_BUS_GAIN_DB,
            ),
            muted: self.muted,
            lpf_cutoff_hz: sanitize_finite_clamp(
                self.lpf_cutoff_hz,
                DEFAULT_LPF_FREQ_HZ,
                MIN_FILTER_CUTOFF_HZ,
                MAX_LPF_FREQ_HZ,
            ),
            hpf_cutoff_hz: sanitize_finite_clamp(
                self.hpf_cutoff_hz,
                DEFAULT_HPF_FREQ_HZ,
                MIN_FILTER_CUTOFF_HZ,
                MAX_HPF_FREQ_HZ,
            ),
            aux_sends,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.gain_db);
        hasher.write_bool(self.muted);
        hasher.write_f32(self.lpf_cutoff_hz);
        hasher.write_f32(self.hpf_cutoff_hz);
        hasher.write_u64(self.aux_sends.len() as u64);
        for (send_name, &level) in &self.aux_sends {
            hasher.write_str(send_name);
            hasher.write_f32(level);
        }
    }
}

/// Partial per-bus parameter overrides declared by a named mixer snapshot.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SnapshotBusOverride {
    pub gain_db: Option<f32>,
    pub muted: Option<bool>,
    pub lpf_cutoff_hz: Option<f32>,
    pub hpf_cutoff_hz: Option<f32>,
    pub aux_sends: BTreeMap<String, f32>,
}

impl SnapshotBusOverride {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_gain_db(mut self, gain_db: f32) -> Self {
        self.gain_db = Some(sanitize_finite_clamp(
            gain_db,
            DEFAULT_BUS_GAIN_DB,
            MIN_BUS_GAIN_DB,
            MAX_BUS_GAIN_DB,
        ));
        self
    }

    #[must_use]
    pub const fn with_muted(mut self, muted: bool) -> Self {
        self.muted = Some(muted);
        self
    }

    #[must_use]
    pub fn with_lpf_cutoff_hz(mut self, cutoff_hz: f32) -> Self {
        self.lpf_cutoff_hz = Some(sanitize_finite_clamp(
            cutoff_hz,
            DEFAULT_LPF_FREQ_HZ,
            MIN_FILTER_CUTOFF_HZ,
            MAX_LPF_FREQ_HZ,
        ));
        self
    }

    #[must_use]
    pub fn with_hpf_cutoff_hz(mut self, cutoff_hz: f32) -> Self {
        self.hpf_cutoff_hz = Some(sanitize_finite_clamp(
            cutoff_hz,
            DEFAULT_HPF_FREQ_HZ,
            MIN_FILTER_CUTOFF_HZ,
            MAX_HPF_FREQ_HZ,
        ));
        self
    }

    #[must_use]
    pub fn with_aux_send(mut self, send_name: impl Into<String>, level: f32) -> Self {
        let safe_level = sanitize_finite_clamp(level, 0.0, 0.0, 1.0);
        self.aux_sends.insert(send_name.into(), safe_level);
        self
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        let mut aux_sends = BTreeMap::new();
        for (name, &level) in &self.aux_sends {
            aux_sends.insert(name.clone(), sanitize_finite_clamp(level, 0.0, 0.0, 1.0));
        }
        Self {
            gain_db: self.gain_db.map(|v| {
                sanitize_finite_clamp(v, DEFAULT_BUS_GAIN_DB, MIN_BUS_GAIN_DB, MAX_BUS_GAIN_DB)
            }),
            muted: self.muted,
            lpf_cutoff_hz: self.lpf_cutoff_hz.map(|v| {
                sanitize_finite_clamp(
                    v,
                    DEFAULT_LPF_FREQ_HZ,
                    MIN_FILTER_CUTOFF_HZ,
                    MAX_LPF_FREQ_HZ,
                )
            }),
            hpf_cutoff_hz: self.hpf_cutoff_hz.map(|v| {
                sanitize_finite_clamp(
                    v,
                    DEFAULT_HPF_FREQ_HZ,
                    MIN_FILTER_CUTOFF_HZ,
                    MAX_HPF_FREQ_HZ,
                )
            }),
            aux_sends,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        write_opt_f32(hasher, self.gain_db);
        write_opt_bool(hasher, self.muted);
        write_opt_f32(hasher, self.lpf_cutoff_hz);
        write_opt_f32(hasher, self.hpf_cutoff_hz);
        hasher.write_u64(self.aux_sends.len() as u64);
        for (send_name, &level) in &self.aux_sends {
            hasher.write_str(send_name);
            hasher.write_f32(level);
        }
    }
}

/// Dynamic ducking matrix entry driven by a source bus activity level.
#[derive(Debug, Clone, PartialEq)]
pub struct SceneDuckingRule {
    pub source_bus: String,
    pub target_bus: String,
    pub duck_gain_db: f32,
    pub lpf_cutoff_hz: Option<f32>,
    pub threshold: f32,
    pub attack_ticks: u32,
    pub release_ticks: u32,
    pub weight: f32,
}

impl SceneDuckingRule {
    #[must_use]
    pub fn new(
        source_bus: impl Into<String>,
        target_bus: impl Into<String>,
        duck_gain_db: f32,
    ) -> Self {
        Self {
            source_bus: source_bus.into(),
            target_bus: target_bus.into(),
            duck_gain_db: sanitize_finite_clamp(duck_gain_db, 0.0, MIN_BUS_GAIN_DB, 0.0),
            lpf_cutoff_hz: None,
            threshold: 0.1,
            attack_ticks: 4,
            release_ticks: 16,
            weight: 1.0,
        }
    }

    #[must_use]
    pub fn with_lpf_cutoff_hz(mut self, cutoff_hz: f32) -> Self {
        self.lpf_cutoff_hz = Some(sanitize_finite_clamp(
            cutoff_hz,
            DEFAULT_LPF_FREQ_HZ,
            MIN_FILTER_CUTOFF_HZ,
            MAX_LPF_FREQ_HZ,
        ));
        self
    }

    #[must_use]
    pub fn with_threshold(mut self, threshold: f32) -> Self {
        self.threshold = sanitize_finite_clamp(threshold, 0.1, 0.0, 1.0);
        self
    }

    #[must_use]
    pub const fn with_attack_release_ticks(
        mut self,
        attack_ticks: u32,
        release_ticks: u32,
    ) -> Self {
        self.attack_ticks = attack_ticks;
        self.release_ticks = release_ticks;
        self
    }

    #[must_use]
    pub fn with_weight(mut self, weight: f32) -> Self {
        self.weight = sanitize_finite_clamp(weight, 1.0, 0.0, 1.0);
        self
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        Self {
            source_bus: self.source_bus.clone(),
            target_bus: self.target_bus.clone(),
            duck_gain_db: sanitize_finite_clamp(self.duck_gain_db, 0.0, MIN_BUS_GAIN_DB, 0.0),
            lpf_cutoff_hz: self.lpf_cutoff_hz.map(|v| {
                sanitize_finite_clamp(
                    v,
                    DEFAULT_LPF_FREQ_HZ,
                    MIN_FILTER_CUTOFF_HZ,
                    MAX_LPF_FREQ_HZ,
                )
            }),
            threshold: sanitize_finite_clamp(self.threshold, 0.1, 0.0, 1.0),
            attack_ticks: self.attack_ticks,
            release_ticks: self.release_ticks,
            weight: sanitize_finite_clamp(self.weight, 1.0, 0.0, 1.0),
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.source_bus);
        hasher.write_str(&self.target_bus);
        hasher.write_f32(self.duck_gain_db);
        write_opt_f32(hasher, self.lpf_cutoff_hz);
        hasher.write_f32(self.threshold);
        hasher.write_u32(self.attack_ticks);
        hasher.write_u32(self.release_ticks);
        hasher.write_f32(self.weight);
    }
}

/// Named mixer snapshot definition containing bus overrides and scene-specific ducking matrix rules.
#[derive(Debug, Clone, PartialEq)]
pub struct NamedMixerSnapshot {
    pub name: String,
    pub priority: i32,
    pub blend_mode: SnapshotBlendMode,
    pub bus_overrides: BTreeMap<String, SnapshotBusOverride>,
    pub ducking_rules: BTreeMap<(String, String), SceneDuckingRule>,
}

impl NamedMixerSnapshot {
    #[must_use]
    pub fn new(name: impl Into<String>, priority: i32) -> Self {
        Self {
            name: name.into(),
            priority,
            blend_mode: SnapshotBlendMode::Weighted,
            bus_overrides: BTreeMap::new(),
            ducking_rules: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_blend_mode(mut self, blend_mode: SnapshotBlendMode) -> Self {
        self.blend_mode = blend_mode;
        self
    }

    #[must_use]
    pub fn with_bus_override(
        mut self,
        bus_name: impl Into<String>,
        bus_override: SnapshotBusOverride,
    ) -> Self {
        self.bus_overrides
            .insert(bus_name.into(), bus_override.sanitized());
        self
    }

    #[must_use]
    pub fn with_ducking_rule(mut self, rule: SceneDuckingRule) -> Self {
        let safe = rule.sanitized();
        let key = (safe.source_bus.clone(), safe.target_bus.clone());
        self.ducking_rules.insert(key, safe);
        self
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        let mut bus_overrides = BTreeMap::new();
        for (bus, ov) in &self.bus_overrides {
            bus_overrides.insert(bus.clone(), ov.sanitized());
        }
        let mut ducking_rules = BTreeMap::new();
        for rule in self.ducking_rules.values() {
            let safe = rule.sanitized();
            ducking_rules.insert((safe.source_bus.clone(), safe.target_bus.clone()), safe);
        }
        Self {
            name: self.name.clone(),
            priority: self.priority,
            blend_mode: self.blend_mode,
            bus_overrides,
            ducking_rules,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.name);
        hasher.write_i32(self.priority);
        hasher.write_u32(self.blend_mode.tag());
        hasher.write_u64(self.bus_overrides.len() as u64);
        for (bus_name, ov) in &self.bus_overrides {
            hasher.write_str(bus_name);
            ov.write_to_hasher(hasher);
        }
        hasher.write_u64(self.ducking_rules.len() as u64);
        for rule in self.ducking_rules.values() {
            rule.write_to_hasher(hasher);
        }
    }
}

/// Fixed-tick interpolation state for an active snapshot layer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SnapshotTransitionState {
    pub start_weight: f32,
    pub target_weight: f32,
    pub elapsed_ticks: u32,
    pub duration_ticks: u32,
    pub curve: TransitionCurve,
}

impl SnapshotTransitionState {
    #[must_use]
    fn evaluate_weight(&self) -> f32 {
        if self.duration_ticks == 0 || self.elapsed_ticks >= self.duration_ticks {
            return sanitize_finite_clamp(self.target_weight, 0.0, 0.0, 1.0);
        }
        let raw_progress = self.elapsed_ticks as f32 / self.duration_ticks as f32;
        let eased = self.curve.evaluate(raw_progress);
        let blended = lerp_f32(self.start_weight, self.target_weight, eased);
        sanitize_finite_clamp(blended, 0.0, 0.0, 1.0)
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.start_weight);
        hasher.write_f32(self.target_weight);
        hasher.write_u32(self.elapsed_ticks);
        hasher.write_u32(self.duration_ticks);
        hasher.write_u32(self.curve.tag());
    }
}

/// Active snapshot instance in the priority stack.
#[derive(Debug, Clone, PartialEq)]
pub struct ActiveSnapshotLayer {
    pub snapshot_name: String,
    pub priority: i32,
    pub current_weight: f32,
    pub target_weight: f32,
    pub transition: Option<SnapshotTransitionState>,
    pub remove_on_zero: bool,
}

impl ActiveSnapshotLayer {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.snapshot_name);
        hasher.write_i32(self.priority);
        hasher.write_f32(self.current_weight);
        hasher.write_f32(self.target_weight);
        match self.transition {
            Some(tr) => {
                hasher.write_bool(true);
                tr.write_to_hasher(hasher);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_bool(self.remove_on_zero);
    }
}

/// Final deterministic per-bus parameters after snapshot blending and dynamic ducking.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedBusMix {
    pub gain_db: f32,
    pub linear_gain: f32,
    pub muted: bool,
    pub mute_weight: f32,
    pub lpf_cutoff_hz: f32,
    pub hpf_cutoff_hz: f32,
    pub aux_sends: BTreeMap<String, f32>,
    pub ducking_attenuation_db: f32,
}

impl ResolvedBusMix {
    fn from_base(base: &BusMixParams) -> Self {
        let gain_db = if base.muted {
            MIN_BUS_GAIN_DB
        } else {
            base.gain_db
        };
        Self {
            gain_db,
            linear_gain: if base.muted {
                0.0
            } else {
                db_to_linear(gain_db)
            },
            muted: base.muted,
            mute_weight: if base.muted { 1.0 } else { 0.0 },
            lpf_cutoff_hz: base.lpf_cutoff_hz,
            hpf_cutoff_hz: base.hpf_cutoff_hz,
            aux_sends: base.aux_sends.clone(),
            ducking_attenuation_db: 0.0,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.gain_db);
        hasher.write_f32(self.linear_gain);
        hasher.write_bool(self.muted);
        hasher.write_f32(self.mute_weight);
        hasher.write_f32(self.lpf_cutoff_hz);
        hasher.write_f32(self.hpf_cutoff_hz);
        hasher.write_u64(self.aux_sends.len() as u64);
        for (send_name, &level) in &self.aux_sends {
            hasher.write_str(send_name);
            hasher.write_f32(level);
        }
        hasher.write_f32(self.ducking_attenuation_db);
    }
}

#[derive(Debug, Clone)]
struct MixerSnapshotBlenderPieState {
    current_tick: u64,
    buses: BTreeMap<String, BusMixParams>,
    definitions: BTreeMap<String, NamedMixerSnapshot>,
    active_layers: BTreeMap<String, ActiveSnapshotLayer>,
    base_ducking_matrix: BTreeMap<(String, String), SceneDuckingRule>,
    bus_activity_levels: BTreeMap<String, f32>,
    ducking_envelopes: BTreeMap<(String, String), f32>,
    resolved_buses: BTreeMap<String, ResolvedBusMix>,
}

/// Deterministic, headless multi-layer mixer snapshot blender with fixed-tick transitions
/// and a dynamic scene ducking matrix.
#[derive(Debug, Clone)]
pub struct MixerSnapshotBlender {
    current_tick: u64,
    buses: BTreeMap<String, BusMixParams>,
    definitions: BTreeMap<String, NamedMixerSnapshot>,
    active_layers: BTreeMap<String, ActiveSnapshotLayer>,
    base_ducking_matrix: BTreeMap<(String, String), SceneDuckingRule>,
    bus_activity_levels: BTreeMap<String, f32>,
    ducking_envelopes: BTreeMap<(String, String), f32>,
    resolved_buses: BTreeMap<String, ResolvedBusMix>,
    pie_snapshot: Option<MixerSnapshotBlenderPieState>,
}

impl Default for MixerSnapshotBlender {
    fn default() -> Self {
        Self::new()
    }
}

impl MixerSnapshotBlender {
    #[must_use]
    pub fn new() -> Self {
        Self {
            current_tick: 0,
            buses: BTreeMap::new(),
            definitions: BTreeMap::new(),
            active_layers: BTreeMap::new(),
            base_ducking_matrix: BTreeMap::new(),
            bus_activity_levels: BTreeMap::new(),
            ducking_envelopes: BTreeMap::new(),
            resolved_buses: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Creates a blender pre-populated with standard buses (`bgm`, `sfx`, `voice`, `ui`)
    /// and all built-in [`SceneMixerPreset`] definitions.
    #[must_use]
    pub fn with_default_scene_presets() -> Self {
        let mut blender = Self::new();
        for bus_name in ["bgm", "sfx", "voice", "ui"] {
            blender.register_bus(bus_name, BusMixParams::default());
        }
        for preset in SceneMixerPreset::ALL {
            blender.register_snapshot(preset.build());
        }
        blender
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Registers or updates a named bus baseline. Registration order does not affect state hashes.
    pub fn register_bus(&mut self, bus_name: impl Into<String>, params: BusMixParams) {
        let name = bus_name.into();
        self.buses.insert(name, params.sanitized());
        self.recompute_resolved_buses();
    }

    /// Registers or updates a named mixer snapshot definition.
    pub fn register_snapshot(&mut self, snapshot: NamedMixerSnapshot) {
        let safe = snapshot.sanitized();
        let name = safe.name.clone();
        let priority = safe.priority;
        self.definitions.insert(name.clone(), safe);
        if let Some(layer) = self.active_layers.get_mut(&name) {
            layer.priority = priority;
        }
        self.recompute_resolved_buses();
    }

    /// Registers or updates a baseline dynamic ducking rule.
    pub fn set_base_ducking_rule(&mut self, rule: SceneDuckingRule) {
        let safe = rule.sanitized();
        let key = (safe.source_bus.clone(), safe.target_bus.clone());
        self.base_ducking_matrix.insert(key, safe);
        self.recompute_resolved_buses();
    }

    /// Removes a baseline dynamic ducking rule.
    pub fn remove_base_ducking_rule(&mut self, source_bus: &str, target_bus: &str) -> bool {
        let removed = self
            .base_ducking_matrix
            .remove(&(source_bus.to_string(), target_bus.to_string()))
            .is_some();
        if removed {
            self.recompute_resolved_buses();
        }
        removed
    }

    /// Sets the instantaneous activity level `[0.0, 1.0]` for a bus used to drive dynamic ducking.
    pub fn set_bus_activity(&mut self, bus_name: impl Into<String>, level: f32) {
        let name = bus_name.into();
        let safe_level = sanitize_finite_clamp(level, 0.0, 0.0, 1.0);
        if safe_level == 0.0 {
            self.bus_activity_levels.remove(&name);
        } else {
            self.bus_activity_levels.insert(name, safe_level);
        }
    }

    #[must_use]
    pub fn bus_activity(&self, bus_name: &str) -> f32 {
        self.bus_activity_levels
            .get(bus_name)
            .copied()
            .unwrap_or(0.0)
    }

    /// Pushes or retargets a named snapshot in the active priority stack with full target weight `1.0`.
    /// If the snapshot is already active or mid-transition, the new transition starts seamlessly
    /// from its current weight to avoid audio pops.
    pub fn push_snapshot(
        &mut self,
        snapshot_name: &str,
        duration_ticks: u32,
        curve: TransitionCurve,
    ) -> bool {
        self.set_snapshot_weight(snapshot_name, 1.0, duration_ticks, curve)
    }

    /// Pushes or retargets a named snapshot toward an arbitrary weight in `[0.0, 1.0]`.
    pub fn set_snapshot_weight(
        &mut self,
        snapshot_name: &str,
        target_weight: f32,
        duration_ticks: u32,
        curve: TransitionCurve,
    ) -> bool {
        let Some(def) = self.definitions.get(snapshot_name) else {
            return false;
        };
        let priority = def.priority;
        let safe_target = sanitize_finite_clamp(target_weight, 0.0, 0.0, 1.0);
        let remove_on_zero = safe_target <= 0.0;

        let current_weight = self
            .active_layers
            .get(snapshot_name)
            .map_or(0.0, |layer| layer.current_weight);

        if duration_ticks == 0 {
            if remove_on_zero {
                self.active_layers.remove(snapshot_name);
            } else {
                self.active_layers.insert(
                    snapshot_name.to_string(),
                    ActiveSnapshotLayer {
                        snapshot_name: snapshot_name.to_string(),
                        priority,
                        current_weight: safe_target,
                        target_weight: safe_target,
                        transition: None,
                        remove_on_zero: false,
                    },
                );
            }
        } else {
            self.active_layers.insert(
                snapshot_name.to_string(),
                ActiveSnapshotLayer {
                    snapshot_name: snapshot_name.to_string(),
                    priority,
                    current_weight,
                    target_weight: safe_target,
                    transition: Some(SnapshotTransitionState {
                        start_weight: current_weight,
                        target_weight: safe_target,
                        elapsed_ticks: 0,
                        duration_ticks,
                        curve,
                    }),
                    remove_on_zero,
                },
            );
        }

        self.recompute_resolved_buses();
        true
    }

    /// Smoothly fades out and removes an active snapshot from the stack.
    pub fn pop_snapshot(
        &mut self,
        snapshot_name: &str,
        duration_ticks: u32,
        curve: TransitionCurve,
    ) -> bool {
        let Some(existing) = self.active_layers.get(snapshot_name) else {
            return false;
        };
        let priority = existing.priority;
        let current_weight = existing.current_weight;

        if duration_ticks == 0 {
            self.active_layers.remove(snapshot_name);
        } else {
            self.active_layers.insert(
                snapshot_name.to_string(),
                ActiveSnapshotLayer {
                    snapshot_name: snapshot_name.to_string(),
                    priority,
                    current_weight,
                    target_weight: 0.0,
                    transition: Some(SnapshotTransitionState {
                        start_weight: current_weight,
                        target_weight: 0.0,
                        elapsed_ticks: 0,
                        duration_ticks,
                        curve,
                    }),
                    remove_on_zero: true,
                },
            );
        }

        self.recompute_resolved_buses();
        true
    }

    /// Cross-fades to a single target snapshot, fading out all other currently active snapshots
    /// from their current weights without discontinuities.
    pub fn transition_to_snapshot(
        &mut self,
        snapshot_name: &str,
        duration_ticks: u32,
        curve: TransitionCurve,
    ) -> bool {
        if !self.definitions.contains_key(snapshot_name) {
            return false;
        }
        let others: Vec<String> = self
            .active_layers
            .keys()
            .filter(|name| name.as_str() != snapshot_name)
            .cloned()
            .collect();
        for other in others {
            let _ = self.pop_snapshot(&other, duration_ticks, curve);
        }
        self.push_snapshot(snapshot_name, duration_ticks, curve)
    }

    /// Advances all snapshot transitions and dynamic ducking envelopes by a single deterministic tick.
    pub fn step_tick(&mut self) {
        self.current_tick = self.current_tick.saturating_add(1);

        let mut finished_zero_layers = Vec::new();
        for (name, layer) in &mut self.active_layers {
            if let Some(mut tr) = layer.transition {
                tr.elapsed_ticks = tr.elapsed_ticks.saturating_add(1);
                layer.current_weight = tr.evaluate_weight();
                if tr.elapsed_ticks >= tr.duration_ticks {
                    layer.current_weight = sanitize_finite_clamp(tr.target_weight, 0.0, 0.0, 1.0);
                    layer.transition = None;
                } else {
                    layer.transition = Some(tr);
                }
            }
            if layer.remove_on_zero && layer.transition.is_none() && layer.current_weight <= 0.0 {
                finished_zero_layers.push(name.clone());
            }
        }
        for name in finished_zero_layers {
            self.active_layers.remove(&name);
        }

        self.step_ducking_envelopes();
        self.recompute_resolved_buses();
    }

    /// Advances the blender by `ticks` consecutive deterministic ticks.
    pub fn step_ticks(&mut self, ticks: u32) {
        for _ in 0..ticks {
            self.step_tick();
        }
    }

    #[must_use]
    pub fn active_layer(&self, snapshot_name: &str) -> Option<&ActiveSnapshotLayer> {
        self.active_layers.get(snapshot_name)
    }

    #[must_use]
    pub fn active_layers(&self) -> &BTreeMap<String, ActiveSnapshotLayer> {
        &self.active_layers
    }

    #[must_use]
    pub fn resolved_bus(&self, bus_name: &str) -> Option<&ResolvedBusMix> {
        self.resolved_buses.get(bus_name)
    }

    #[must_use]
    pub fn resolved_buses(&self) -> &BTreeMap<String, ResolvedBusMix> {
        &self.resolved_buses
    }

    #[must_use]
    pub fn ducking_envelope(&self, source_bus: &str, target_bus: &str) -> f32 {
        self.ducking_envelopes
            .get(&(source_bus.to_string(), target_bus.to_string()))
            .copied()
            .unwrap_or(0.0)
    }

    /// Resets transient runtime state (active stack, tick counter, bus activity, ducking envelopes)
    /// while preserving registered buses, snapshot definitions, and baseline ducking rules.
    pub fn reset_runtime(&mut self) {
        self.current_tick = 0;
        self.active_layers.clear();
        self.bus_activity_levels.clear();
        self.ducking_envelopes.clear();
        self.recompute_resolved_buses();
    }

    /// Computes a canonical BLAKE3 digest over the full blender configuration, active stack,
    /// ducking envelopes, and resolved bus parameters.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(STATE_HASH_DOMAIN);
        hasher.write_u64(self.current_tick);

        hasher.write_u64(self.buses.len() as u64);
        for (bus_name, params) in &self.buses {
            hasher.write_str(bus_name);
            params.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.definitions.len() as u64);
        for def in self.definitions.values() {
            def.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.active_layers.len() as u64);
        for layer in self.active_layers.values() {
            layer.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.base_ducking_matrix.len() as u64);
        for rule in self.base_ducking_matrix.values() {
            rule.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.bus_activity_levels.len() as u64);
        for (bus_name, &level) in &self.bus_activity_levels {
            hasher.write_str(bus_name);
            hasher.write_f32(level);
        }

        hasher.write_u64(self.ducking_envelopes.len() as u64);
        for ((src, dst), &env) in &self.ducking_envelopes {
            hasher.write_str(src);
            hasher.write_str(dst);
            hasher.write_f32(env);
        }

        hasher.write_u64(self.resolved_buses.len() as u64);
        for (bus_name, resolved) in &self.resolved_buses {
            hasher.write_str(bus_name);
            resolved.write_to_hasher(&mut hasher);
        }

        hasher.finalize()
    }

    fn effective_ducking_matrix(&self) -> BTreeMap<(String, String), SceneDuckingRule> {
        let mut effective = self.base_ducking_matrix.clone();

        let priority_tiers = self.active_layers_by_priority();
        for layers in priority_tiers.values() {
            let mut tier_keys: BTreeSet<(String, String)> = BTreeSet::new();
            for (layer, def) in layers {
                if layer.current_weight > 0.0 {
                    for key in def.ducking_rules.keys() {
                        tier_keys.insert(key.clone());
                    }
                }
            }

            for key in tier_keys {
                let mut weight_sum = 0.0_f32;
                let mut gain_sum = 0.0_f32;
                let mut threshold_sum = 0.0_f32;
                let mut rule_weight_sum = 0.0_f32;
                let mut attack_sum = 0.0_f32;
                let mut release_sum = 0.0_f32;
                let mut lpf_weight_sum = 0.0_f32;
                let mut lpf_sum = 0.0_f32;

                for (layer, def) in layers {
                    let w = layer.current_weight;
                    if w <= 0.0 {
                        continue;
                    }
                    if let Some(rule) = def.ducking_rules.get(&key) {
                        weight_sum += w;
                        gain_sum += rule.duck_gain_db * w;
                        threshold_sum += rule.threshold * w;
                        rule_weight_sum += rule.weight * w;
                        attack_sum += rule.attack_ticks as f32 * w;
                        release_sum += rule.release_ticks as f32 * w;
                        if let Some(lpf) = rule.lpf_cutoff_hz {
                            lpf_weight_sum += w;
                            lpf_sum += lpf * w;
                        }
                    }
                }

                if weight_sum <= 0.0 {
                    continue;
                }

                let tier_alpha = weight_sum.min(1.0);
                let tier_gain_db =
                    sanitize_finite_clamp(gain_sum / weight_sum, 0.0, MIN_BUS_GAIN_DB, 0.0);
                let tier_threshold =
                    sanitize_finite_clamp(threshold_sum / weight_sum, 0.1, 0.0, 1.0);
                let tier_rule_weight =
                    sanitize_finite_clamp(rule_weight_sum / weight_sum, 1.0, 0.0, 1.0);
                let tier_attack = (attack_sum / weight_sum).round().max(0.0) as u32;
                let tier_release = (release_sum / weight_sum).round().max(0.0) as u32;
                let tier_lpf = if lpf_weight_sum > 0.0 {
                    Some(sanitize_finite_clamp(
                        lpf_sum / lpf_weight_sum,
                        DEFAULT_LPF_FREQ_HZ,
                        MIN_FILTER_CUTOFF_HZ,
                        MAX_LPF_FREQ_HZ,
                    ))
                } else {
                    None
                };

                let blended_rule = if let Some(prev) = effective.get(&key) {
                    let lpf_cutoff_hz = match (prev.lpf_cutoff_hz, tier_lpf) {
                        (Some(a), Some(b)) => Some(lerp_f32(a, b, tier_alpha)),
                        (None, Some(b)) => Some(lerp_f32(DEFAULT_LPF_FREQ_HZ, b, tier_alpha)),
                        (Some(a), None) => Some(a),
                        (None, None) => None,
                    };
                    SceneDuckingRule {
                        source_bus: key.0.clone(),
                        target_bus: key.1.clone(),
                        duck_gain_db: lerp_f32(prev.duck_gain_db, tier_gain_db, tier_alpha),
                        lpf_cutoff_hz,
                        threshold: lerp_f32(prev.threshold, tier_threshold, tier_alpha),
                        attack_ticks: lerp_f32(
                            prev.attack_ticks as f32,
                            tier_attack as f32,
                            tier_alpha,
                        )
                        .round()
                        .max(0.0) as u32,
                        release_ticks: lerp_f32(
                            prev.release_ticks as f32,
                            tier_release as f32,
                            tier_alpha,
                        )
                        .round()
                        .max(0.0) as u32,
                        weight: lerp_f32(prev.weight, tier_rule_weight, tier_alpha),
                    }
                } else {
                    SceneDuckingRule {
                        source_bus: key.0.clone(),
                        target_bus: key.1.clone(),
                        duck_gain_db: sanitize_finite_clamp(
                            tier_gain_db * tier_alpha,
                            0.0,
                            MIN_BUS_GAIN_DB,
                            0.0,
                        ),
                        lpf_cutoff_hz: tier_lpf
                            .map(|b| lerp_f32(DEFAULT_LPF_FREQ_HZ, b, tier_alpha)),
                        threshold: tier_threshold,
                        attack_ticks: tier_attack,
                        release_ticks: tier_release,
                        weight: sanitize_finite_clamp(tier_rule_weight * tier_alpha, 0.0, 0.0, 1.0),
                    }
                };

                effective.insert(key, blended_rule.sanitized());
            }
        }

        effective
    }

    fn step_ducking_envelopes(&mut self) {
        let matrix = self.effective_ducking_matrix();
        let mut all_keys: BTreeSet<(String, String)> = BTreeSet::new();
        for key in matrix.keys() {
            all_keys.insert(key.clone());
        }
        for key in self.ducking_envelopes.keys() {
            all_keys.insert(key.clone());
        }

        let mut next_envelopes = BTreeMap::new();
        for key in all_keys {
            let current = self.ducking_envelopes.get(&key).copied().unwrap_or(0.0);
            if let Some(rule) = matrix.get(&key) {
                let source_level = self.bus_activity(&rule.source_bus);
                let triggered = source_level >= rule.threshold && rule.weight > 0.0;
                let next = if triggered {
                    if rule.attack_ticks == 0 {
                        1.0
                    } else {
                        let step = 1.0 / rule.attack_ticks as f32;
                        sanitize_finite_clamp(current + step, 1.0, 0.0, 1.0)
                    }
                } else if rule.release_ticks == 0 {
                    0.0
                } else {
                    let step = 1.0 / rule.release_ticks as f32;
                    sanitize_finite_clamp(current - step, 0.0, 0.0, 1.0)
                };
                if next > 0.0 {
                    next_envelopes.insert(key, next);
                }
            } else {
                // Rule disappeared; decay smoothly over 16 ticks to avoid pops.
                let next = sanitize_finite_clamp(current - (1.0 / 16.0), 0.0, 0.0, 1.0);
                if next > 0.0 {
                    next_envelopes.insert(key, next);
                }
            }
        }
        self.ducking_envelopes = next_envelopes;
    }

    fn active_layers_by_priority(
        &self,
    ) -> BTreeMap<i32, Vec<(&ActiveSnapshotLayer, &NamedMixerSnapshot)>> {
        let mut grouped: BTreeMap<i32, Vec<(&ActiveSnapshotLayer, &NamedMixerSnapshot)>> =
            BTreeMap::new();
        for layer in self.active_layers.values() {
            if layer.current_weight <= 0.0 {
                continue;
            }
            if let Some(def) = self.definitions.get(&layer.snapshot_name) {
                grouped.entry(def.priority).or_default().push((layer, def));
            }
        }
        grouped
    }

    fn recompute_resolved_buses(&mut self) {
        let priority_tiers = self.active_layers_by_priority();
        let ducking_matrix = self.effective_ducking_matrix();
        let mut resolved = BTreeMap::new();

        for (bus_name, base) in &self.buses {
            let mut state = ResolvedBusMix::from_base(base);

            for layers in priority_tiers.values() {
                let mut gain_w_sum = 0.0_f32;
                let mut gain_val_sum = 0.0_f32;

                let mut mute_w_sum = 0.0_f32;
                let mut mute_val_sum = 0.0_f32;

                let mut lpf_w_sum = 0.0_f32;
                let mut lpf_val_sum = 0.0_f32;

                let mut hpf_w_sum = 0.0_f32;
                let mut hpf_val_sum = 0.0_f32;

                let mut send_acc: BTreeMap<String, (f32, f32)> = BTreeMap::new();

                for (layer, def) in layers {
                    let w = layer.current_weight;
                    if w <= 0.0 {
                        continue;
                    }
                    let ov = def.bus_overrides.get(bus_name);
                    let exclusive = def.blend_mode == SnapshotBlendMode::Exclusive;

                    let target_muted = ov.and_then(|o| o.muted).or(if exclusive {
                        Some(base.muted)
                    } else {
                        None
                    });
                    if let Some(muted) = target_muted {
                        mute_w_sum += w;
                        mute_val_sum += if muted { w } else { 0.0 };
                    }

                    let target_gain_db = ov.and_then(|o| o.gain_db).or_else(|| {
                        if target_muted == Some(true) {
                            Some(MIN_BUS_GAIN_DB)
                        } else if exclusive {
                            Some(base.gain_db)
                        } else {
                            None
                        }
                    });
                    if let Some(gain_db) = target_gain_db {
                        gain_w_sum += w;
                        gain_val_sum += gain_db * w;
                    }

                    let target_lpf = ov.and_then(|o| o.lpf_cutoff_hz).or(if exclusive {
                        Some(base.lpf_cutoff_hz)
                    } else {
                        None
                    });
                    if let Some(lpf) = target_lpf {
                        lpf_w_sum += w;
                        lpf_val_sum += lpf * w;
                    }

                    let target_hpf = ov.and_then(|o| o.hpf_cutoff_hz).or(if exclusive {
                        Some(base.hpf_cutoff_hz)
                    } else {
                        None
                    });
                    if let Some(hpf) = target_hpf {
                        hpf_w_sum += w;
                        hpf_val_sum += hpf * w;
                    }

                    if let Some(ov) = ov {
                        for (send_name, &send_level) in &ov.aux_sends {
                            let entry = send_acc.entry(send_name.clone()).or_insert((0.0, 0.0));
                            entry.0 += w;
                            entry.1 += send_level * w;
                        }
                    } else if exclusive {
                        for (send_name, &send_level) in &base.aux_sends {
                            let entry = send_acc.entry(send_name.clone()).or_insert((0.0, 0.0));
                            entry.0 += w;
                            entry.1 += send_level * w;
                        }
                    }
                }

                if gain_w_sum > 0.0 {
                    let target = sanitize_finite_clamp(
                        gain_val_sum / gain_w_sum,
                        DEFAULT_BUS_GAIN_DB,
                        MIN_BUS_GAIN_DB,
                        MAX_BUS_GAIN_DB,
                    );
                    state.gain_db = lerp_f32(state.gain_db, target, gain_w_sum.min(1.0));
                }

                if mute_w_sum > 0.0 {
                    let target = sanitize_finite_clamp(mute_val_sum / mute_w_sum, 0.0, 0.0, 1.0);
                    state.mute_weight = lerp_f32(state.mute_weight, target, mute_w_sum.min(1.0));
                }

                if lpf_w_sum > 0.0 {
                    let target = sanitize_finite_clamp(
                        lpf_val_sum / lpf_w_sum,
                        DEFAULT_LPF_FREQ_HZ,
                        MIN_FILTER_CUTOFF_HZ,
                        MAX_LPF_FREQ_HZ,
                    );
                    state.lpf_cutoff_hz = lerp_f32(state.lpf_cutoff_hz, target, lpf_w_sum.min(1.0));
                }

                if hpf_w_sum > 0.0 {
                    let target = sanitize_finite_clamp(
                        hpf_val_sum / hpf_w_sum,
                        DEFAULT_HPF_FREQ_HZ,
                        MIN_FILTER_CUTOFF_HZ,
                        MAX_HPF_FREQ_HZ,
                    );
                    state.hpf_cutoff_hz = lerp_f32(state.hpf_cutoff_hz, target, hpf_w_sum.min(1.0));
                }

                for (send_name, (w_sum, val_sum)) in send_acc {
                    if w_sum > 0.0 {
                        let current_send = state.aux_sends.get(&send_name).copied().unwrap_or(0.0);
                        let target_send = sanitize_finite_clamp(val_sum / w_sum, 0.0, 0.0, 1.0);
                        let blended_send = lerp_f32(current_send, target_send, w_sum.min(1.0));
                        state.aux_sends.insert(send_name, blended_send);
                    }
                }
            }

            // Apply dynamic scene ducking matrix targeting this bus.
            let mut total_duck_db = 0.0_f32;
            for ((src, dst), rule) in &ducking_matrix {
                if dst != bus_name {
                    continue;
                }
                let env = self
                    .ducking_envelopes
                    .get(&(src.clone(), dst.clone()))
                    .copied()
                    .unwrap_or(0.0);
                let duck_strength = sanitize_finite_clamp(env * rule.weight, 0.0, 0.0, 1.0);
                if duck_strength <= 0.0 {
                    continue;
                }
                total_duck_db += rule.duck_gain_db * duck_strength;
                if let Some(duck_lpf) = rule.lpf_cutoff_hz {
                    let target_lpf = state.lpf_cutoff_hz.min(duck_lpf);
                    state.lpf_cutoff_hz = lerp_f32(state.lpf_cutoff_hz, target_lpf, duck_strength);
                }
            }

            state.ducking_attenuation_db =
                sanitize_finite_clamp(total_duck_db, 0.0, MIN_BUS_GAIN_DB, 0.0);
            state.gain_db = sanitize_finite_clamp(
                state.gain_db + state.ducking_attenuation_db,
                DEFAULT_BUS_GAIN_DB,
                MIN_BUS_GAIN_DB,
                MAX_BUS_GAIN_DB,
            );
            state.muted = state.mute_weight >= 0.5;
            state.linear_gain = if state.muted {
                0.0
            } else {
                db_to_linear(state.gain_db)
            };

            resolved.insert(bus_name.clone(), state);
        }

        self.resolved_buses = resolved;
    }
}

impl PieParticipant for MixerSnapshotBlender {
    fn participant_name(&self) -> &'static str {
        "audio_mixer_snapshot"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(MixerSnapshotBlenderPieState {
            current_tick: self.current_tick,
            buses: self.buses.clone(),
            definitions: self.definitions.clone(),
            active_layers: self.active_layers.clone(),
            base_ducking_matrix: self.base_ducking_matrix.clone(),
            bus_activity_levels: self.bus_activity_levels.clone(),
            ducking_envelopes: self.ducking_envelopes.clone(),
            resolved_buses: self.resolved_buses.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_tick = saved.current_tick;
            self.buses = saved.buses;
            self.definitions = saved.definitions;
            self.active_layers = saved.active_layers;
            self.base_ducking_matrix = saved.base_ducking_matrix;
            self.bus_activity_levels = saved.bus_activity_levels;
            self.ducking_envelopes = saved.ducking_envelopes;
            self.resolved_buses = saved.resolved_buses;
        } else {
            self.reset_runtime();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn write_opt_f32(hasher: &mut Blake3Hasher, value: Option<f32>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_f32(v);
        }
        None => hasher.write_bool(false),
    }
}

fn write_opt_bool(hasher: &mut Blake3Hasher, value: Option<bool>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_bool(v);
        }
        None => hasher.write_bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_curves_are_monotonic_and_hit_exact_endpoints() {
        for curve in [
            TransitionCurve::Linear,
            TransitionCurve::SmoothStep,
            TransitionCurve::Exponential,
        ] {
            assert_eq!(curve.evaluate(0.0), 0.0);
            assert_eq!(curve.evaluate(1.0), 1.0);
            assert_eq!(curve.evaluate(f32::NAN), 0.0);
            assert_eq!(curve.evaluate(f32::NEG_INFINITY), 0.0);
            assert_eq!(curve.evaluate(f32::INFINITY), 0.0);

            let mut prev = 0.0;
            for step in 1..=20 {
                let t = step as f32 / 20.0;
                let y = curve.evaluate(t);
                assert!(y >= prev, "{curve:?} decreased at t={t}: {prev} -> {y}");
                assert!((0.0..=1.0).contains(&y));
                prev = y;
            }
        }
        assert!(
            TransitionCurve::Exponential.evaluate(0.25) > TransitionCurve::Linear.evaluate(0.25)
        );
        assert!(
            TransitionCurve::SmoothStep.evaluate(0.25) < TransitionCurve::Linear.evaluate(0.25)
        );
    }

    #[test]
    fn interrupted_transition_resumes_continuously_without_pop() {
        let mut blender = MixerSnapshotBlender::with_default_scene_presets();
        assert!(blender.push_snapshot("underwater", 10, TransitionCurve::SmoothStep));
        blender.step_ticks(4);

        let mid_weight = blender.active_layer("underwater").unwrap().current_weight;
        let mid_lpf = blender.resolved_bus("bgm").unwrap().lpf_cutoff_hz;
        assert!(mid_weight > 0.0 && mid_weight < 1.0);

        // Interrupt mid-transition with a fade-out.
        assert!(blender.pop_snapshot("underwater", 10, TransitionCurve::Linear));
        assert_eq!(
            blender.active_layer("underwater").unwrap().current_weight,
            mid_weight
        );
        assert_eq!(blender.resolved_bus("bgm").unwrap().lpf_cutoff_hz, mid_lpf);

        // Step one tick: weight must move smoothly downward, not jump to 0 or 1.
        blender.step_tick();
        let next_weight = blender.active_layer("underwater").unwrap().current_weight;
        assert!(next_weight < mid_weight);
        assert!((mid_weight - next_weight) < 0.15);

        blender.step_ticks(9);
        assert!(blender.active_layer("underwater").is_none());
    }

    #[test]
    fn non_finite_inputs_are_sanitized_without_panic() {
        let mut blender = MixerSnapshotBlender::new();
        blender.register_bus(
            "bgm",
            BusMixParams::new()
                .with_gain_db(f32::NAN)
                .with_lpf_cutoff_hz(f32::INFINITY)
                .with_hpf_cutoff_hz(f32::NEG_INFINITY)
                .with_aux_send("reverb", f32::NAN),
        );
        blender.register_snapshot(
            NamedMixerSnapshot::new("bad_snap", 10)
                .with_bus_override(
                    "bgm",
                    SnapshotBusOverride::new()
                        .with_gain_db(f32::INFINITY)
                        .with_lpf_cutoff_hz(f32::NAN)
                        .with_hpf_cutoff_hz(f32::INFINITY)
                        .with_aux_send("reverb", f32::NEG_INFINITY),
                )
                .with_ducking_rule(
                    SceneDuckingRule::new("voice", "bgm", f32::NAN)
                        .with_threshold(f32::INFINITY)
                        .with_weight(f32::NAN),
                ),
        );
        blender.set_bus_activity("voice", f32::NAN);
        assert!(blender.set_snapshot_weight("bad_snap", f32::NAN, 4, TransitionCurve::Linear));
        blender.step_ticks(5);

        let bus = blender.resolved_bus("bgm").unwrap();
        assert!(bus.gain_db.is_finite());
        assert!(bus.linear_gain.is_finite());
        assert!(bus.lpf_cutoff_hz.is_finite());
        assert!(bus.hpf_cutoff_hz.is_finite());
        assert!(bus.ducking_attenuation_db.is_finite());
    }
}
