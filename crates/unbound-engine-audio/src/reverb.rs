use std::cmp::Ordering;

use unbound_engine_core::Vec3;

pub const DEFAULT_REVERB_SMOOTHING_SECS: f32 = 0.25;

pub const DEFAULT_OCCLUSION_ATTACK_SECS: f32 = 0.06;

pub const DEFAULT_OCCLUSION_RELEASE_SECS: f32 = 0.10;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbPresetParams {
    pub wet_mix: f32,
    pub decay_secs: f32,
    pub damping: f32,
    pub pre_delay_ms: f32,
    pub early_reflections_gain: f32,
    pub room_size: f32,
}

impl Default for ReverbPresetParams {
    fn default() -> Self {
        Self::dry()
    }
}

impl ReverbPresetParams {
    #[must_use]
    pub const fn dry() -> Self {
        Self {
            wet_mix: 0.0,
            decay_secs: 0.25,
            damping: 0.5,
            pre_delay_ms: 0.0,
            early_reflections_gain: 0.0,
            room_size: 0.1,
        }
    }

    #[must_use]
    pub const fn small_room() -> Self {
        Self {
            wet_mix: 0.28,
            decay_secs: 0.65,
            damping: 0.6,
            pre_delay_ms: 8.0,
            early_reflections_gain: 0.45,
            room_size: 0.35,
        }
    }

    #[must_use]
    pub const fn hall() -> Self {
        Self {
            wet_mix: 0.52,
            decay_secs: 2.2,
            damping: 0.42,
            pre_delay_ms: 24.0,
            early_reflections_gain: 0.55,
            room_size: 0.72,
        }
    }

    #[must_use]
    pub const fn cavern() -> Self {
        Self {
            wet_mix: 0.78,
            decay_secs: 4.8,
            damping: 0.25,
            pre_delay_ms: 48.0,
            early_reflections_gain: 0.65,
            room_size: 0.95,
        }
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.wet_mix.is_finite()
            || !(0.0..=1.0).contains(&self.wet_mix)
            || !self.decay_secs.is_finite()
            || !(0.05..=20.0).contains(&self.decay_secs)
            || !self.damping.is_finite()
            || !(0.0..=1.0).contains(&self.damping)
            || !self.pre_delay_ms.is_finite()
            || !(0.0..=250.0).contains(&self.pre_delay_ms)
            || !self.early_reflections_gain.is_finite()
            || !(0.0..=1.0).contains(&self.early_reflections_gain)
            || !self.room_size.is_finite()
            || !(0.0..=1.0).contains(&self.room_size)
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let fallback = Self::dry();
        Self {
            wet_mix: sanitize_range(self.wet_mix, 0.0, 1.0, fallback.wet_mix),
            decay_secs: sanitize_range(self.decay_secs, 0.05, 20.0, fallback.decay_secs),
            damping: sanitize_range(self.damping, 0.0, 1.0, fallback.damping),
            pre_delay_ms: sanitize_range(self.pre_delay_ms, 0.0, 250.0, fallback.pre_delay_ms),
            early_reflections_gain: sanitize_range(
                self.early_reflections_gain,
                0.0,
                1.0,
                fallback.early_reflections_gain,
            ),
            room_size: sanitize_range(self.room_size, 0.0, 1.0, fallback.room_size),
        }
    }

    #[must_use]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        let a = self.sanitized();
        let b = other.sanitized();
        let alpha = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            wet_mix: a.wet_mix + (b.wet_mix - a.wet_mix) * alpha,
            decay_secs: a.decay_secs + (b.decay_secs - a.decay_secs) * alpha,
            damping: a.damping + (b.damping - a.damping) * alpha,
            pre_delay_ms: a.pre_delay_ms + (b.pre_delay_ms - a.pre_delay_ms) * alpha,
            early_reflections_gain: a.early_reflections_gain
                + (b.early_reflections_gain - a.early_reflections_gain) * alpha,
            room_size: a.room_size + (b.room_size - a.room_size) * alpha,
        }
        .sanitized()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReverbZoneShape {
    Sphere {
        center: Vec3,
        inner_radius: f32,
        outer_radius: f32,
    },
    Box {
        center: Vec3,
        half_extents: Vec3,
        fade_distance: f32,
    },
}

impl ReverbZoneShape {
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        match *self {
            Self::Sphere {
                center,
                inner_radius,
                outer_radius,
            } => {
                !center.is_finite()
                    || !inner_radius.is_finite()
                    || !outer_radius.is_finite()
                    || inner_radius < 0.0
                    || outer_radius <= 0.0
                    || inner_radius > outer_radius
            }
            Self::Box {
                center,
                half_extents,
                fade_distance,
            } => {
                !center.is_finite()
                    || !half_extents.is_finite()
                    || !fade_distance.is_finite()
                    || half_extents.x < 0.0
                    || half_extents.y < 0.0
                    || half_extents.z < 0.0
                    || fade_distance < 0.0
            }
        }
    }

    #[must_use]
    pub fn evaluate_weight(&self, position: Vec3) -> Option<f32> {
        if !position.is_finite() {
            return None;
        }
        match *self {
            Self::Sphere {
                center,
                inner_radius,
                outer_radius,
            } => {
                if !center.is_finite() || !outer_radius.is_finite() || outer_radius <= 0.0 {
                    return None;
                }
                let inner = if inner_radius.is_finite() {
                    inner_radius.clamp(0.0, outer_radius)
                } else {
                    0.0
                };
                let dist = position.distance(center);
                if !dist.is_finite() {
                    return None;
                }
                if dist <= inner {
                    return Some(1.0);
                }
                if dist >= outer_radius {
                    return Some(0.0);
                }
                let span = outer_radius - inner;
                if span <= 1e-6 {
                    return Some(0.0);
                }
                let t = ((dist - inner) / span).clamp(0.0, 1.0);
                Some((1.0 - smoothstep(t)).clamp(0.0, 1.0))
            }
            Self::Box {
                center,
                half_extents,
                fade_distance,
            } => {
                if !center.is_finite()
                    || !half_extents.is_finite()
                    || !fade_distance.is_finite()
                    || half_extents.x < 0.0
                    || half_extents.y < 0.0
                    || half_extents.z < 0.0
                    || fade_distance < 0.0
                {
                    return None;
                }
                let delta = (position - center).abs() - half_extents;
                let outside = delta.max(Vec3::ZERO);
                let dist = outside.length();
                if !dist.is_finite() {
                    return None;
                }
                if dist <= 0.0 {
                    return Some(1.0);
                }
                if fade_distance <= 1e-6 || dist >= fade_distance {
                    return Some(0.0);
                }
                let t = (dist / fade_distance).clamp(0.0, 1.0);
                Some((1.0 - smoothstep(t)).clamp(0.0, 1.0))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbZone {
    pub zone_id: u64,
    pub priority: i32,
    pub shape: ReverbZoneShape,
    pub params: ReverbPresetParams,
    pub enabled: bool,
}

impl ReverbZone {
    #[must_use]
    pub const fn new(
        zone_id: u64,
        priority: i32,
        shape: ReverbZoneShape,
        params: ReverbPresetParams,
    ) -> Self {
        Self {
            zone_id,
            priority,
            shape,
            params,
            enabled: true,
        }
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.shape.has_malformed_params() || self.params.has_malformed_params()
    }

    #[must_use]
    pub fn evaluate_weight(&self, listener_position: Vec3) -> f32 {
        if !self.enabled {
            return 0.0;
        }
        self.shape.evaluate_weight(listener_position).unwrap_or(0.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbBlendResult {
    pub params: ReverbPresetParams,
    pub dominant_zone_id: Option<u64>,
    pub active_zone_count: usize,
    pub total_weight: f32,
}

#[must_use]
pub fn evaluate_reverb_zones<'a>(
    zones: impl IntoIterator<Item = &'a ReverbZone>,
    listener_position: Vec3,
    fallback: ReverbPresetParams,
) -> ReverbBlendResult {
    let mut contributors = Vec::new();
    evaluate_reverb_zones_with_scratch(zones, listener_position, fallback, &mut contributors)
}

#[must_use]
pub fn evaluate_reverb_zones_with_scratch<'a>(
    zones: impl IntoIterator<Item = &'a ReverbZone>,
    listener_position: Vec3,
    fallback: ReverbPresetParams,
    contributors: &mut Vec<(i32, u64, f32, ReverbPresetParams)>,
) -> ReverbBlendResult {
    contributors.clear();
    let clean_fallback = fallback.sanitized();
    if !listener_position.is_finite() {
        return ReverbBlendResult {
            params: clean_fallback,
            dominant_zone_id: None,
            active_zone_count: 0,
            total_weight: 0.0,
        };
    }

    for zone in zones {
        let weight = zone.evaluate_weight(listener_position);
        if weight.is_finite() && weight > 0.0 {
            contributors.push((zone.priority, zone.zone_id, weight, zone.params.sanitized()));
        }
    }

    if contributors.is_empty() {
        return ReverbBlendResult {
            params: clean_fallback,
            dominant_zone_id: None,
            active_zone_count: 0,
            total_weight: 0.0,
        };
    }

    contributors.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut remaining_budget = 1.0_f64;
    let mut wet_mix = 0.0_f64;
    let mut decay_secs = 0.0_f64;
    let mut damping = 0.0_f64;
    let mut pre_delay_ms = 0.0_f64;
    let mut early_reflections_gain = 0.0_f64;
    let mut room_size = 0.0_f64;
    let mut dominant: Option<(f64, i32, u64)> = None;

    let mut idx = 0;
    while idx < contributors.len() && remaining_budget > 1e-6 {
        let tier_priority = contributors[idx].0;
        let mut tier_end = idx + 1;
        while tier_end < contributors.len() && contributors[tier_end].0 == tier_priority {
            tier_end += 1;
        }

        let tier_slice = &contributors[idx..tier_end];
        let tier_weight_sum: f64 = tier_slice.iter().map(|entry| f64::from(entry.2)).sum();
        if tier_weight_sum > 1e-9 {
            let tier_coverage = tier_weight_sum.min(1.0);
            let tier_share = remaining_budget * tier_coverage;
            remaining_budget = (remaining_budget - tier_share).max(0.0);

            for &(priority, zone_id, raw_weight, params) in tier_slice {
                let effective = tier_share * (f64::from(raw_weight) / tier_weight_sum);
                wet_mix += f64::from(params.wet_mix) * effective;
                decay_secs += f64::from(params.decay_secs) * effective;
                damping += f64::from(params.damping) * effective;
                pre_delay_ms += f64::from(params.pre_delay_ms) * effective;
                early_reflections_gain += f64::from(params.early_reflections_gain) * effective;
                room_size += f64::from(params.room_size) * effective;

                let replace_dominant = match dominant {
                    None => true,
                    Some((best_w, best_p, best_id)) => match effective.total_cmp(&best_w) {
                        Ordering::Greater => true,
                        Ordering::Less => false,
                        Ordering::Equal => {
                            priority > best_p || (priority == best_p && zone_id < best_id)
                        }
                    },
                };
                if replace_dominant {
                    dominant = Some((effective, priority, zone_id));
                }
            }
        }

        idx = tier_end;
    }

    let total_weight = (1.0 - remaining_budget).clamp(0.0, 1.0) as f32;
    if remaining_budget > 0.0 {
        wet_mix += f64::from(clean_fallback.wet_mix) * remaining_budget;
        decay_secs += f64::from(clean_fallback.decay_secs) * remaining_budget;
        damping += f64::from(clean_fallback.damping) * remaining_budget;
        pre_delay_ms += f64::from(clean_fallback.pre_delay_ms) * remaining_budget;
        early_reflections_gain +=
            f64::from(clean_fallback.early_reflections_gain) * remaining_budget;
        room_size += f64::from(clean_fallback.room_size) * remaining_budget;
    }

    let blended = ReverbPresetParams {
        wet_mix: wet_mix as f32,
        decay_secs: decay_secs as f32,
        damping: damping as f32,
        pre_delay_ms: pre_delay_ms as f32,
        early_reflections_gain: early_reflections_gain as f32,
        room_size: room_size as f32,
    }
    .sanitized();

    ReverbBlendResult {
        params: blended,
        dominant_zone_id: dominant.map(|(_, _, id)| id),
        active_zone_count: contributors.len(),
        total_weight,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReverbZoneSmoother {
    current: ReverbPresetParams,
    target: ReverbPresetParams,
    dominant_zone_id: Option<u64>,
    smoothing_time_secs: f32,
}

impl Default for ReverbZoneSmoother {
    fn default() -> Self {
        Self::new(ReverbPresetParams::dry(), DEFAULT_REVERB_SMOOTHING_SECS)
    }
}

impl ReverbZoneSmoother {
    #[must_use]
    pub fn new(initial: ReverbPresetParams, smoothing_time_secs: f32) -> Self {
        let clean = initial.sanitized();
        let tau = if smoothing_time_secs.is_finite() {
            smoothing_time_secs.clamp(0.0, 10.0)
        } else {
            DEFAULT_REVERB_SMOOTHING_SECS
        };
        Self {
            current: clean,
            target: clean,
            dominant_zone_id: None,
            smoothing_time_secs: tau,
        }
    }

    #[must_use]
    pub const fn current(&self) -> ReverbPresetParams {
        self.current
    }

    #[must_use]
    pub const fn target(&self) -> ReverbPresetParams {
        self.target
    }

    #[must_use]
    pub const fn dominant_zone_id(&self) -> Option<u64> {
        self.dominant_zone_id
    }

    #[must_use]
    pub const fn smoothing_time_secs(&self) -> f32 {
        self.smoothing_time_secs
    }

    pub fn set_smoothing_time_secs(&mut self, secs: f32) {
        if secs.is_finite() {
            self.smoothing_time_secs = secs.clamp(0.0, 10.0);
        }
    }

    pub fn step(&mut self, target: ReverbBlendResult, dt_secs: f32) -> ReverbPresetParams {
        let clean_target = target.params.sanitized();
        self.target = clean_target;
        self.dominant_zone_id = target.dominant_zone_id;

        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return self.current;
        }
        if self.smoothing_time_secs <= 1e-6 {
            self.current = clean_target;
            return self.current;
        }
        let alpha = (1.0 - (-dt_secs / self.smoothing_time_secs).exp()).clamp(0.0, 1.0);
        self.current = self.current.lerp(clean_target, alpha);
        self.current
    }

    pub fn reset(&mut self, params: ReverbPresetParams, dominant_zone_id: Option<u64>) {
        let clean = params.sanitized();
        self.current = clean;
        self.target = clean;
        self.dominant_zone_id = dominant_zone_id;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioObstacleSample {
    pub occlusion: f32,
    pub obstruction: f32,
    pub thickness_factor: f32,
}

impl Default for AudioObstacleSample {
    fn default() -> Self {
        Self::new(0.0, 0.0)
    }
}

impl AudioObstacleSample {
    #[must_use]
    pub const fn new(occlusion: f32, obstruction: f32) -> Self {
        Self {
            occlusion,
            obstruction,
            thickness_factor: 1.0,
        }
    }

    #[must_use]
    pub const fn occlusion_only(occlusion: f32) -> Self {
        Self::new(occlusion, 0.0)
    }

    #[must_use]
    pub const fn obstruction_only(obstruction: f32) -> Self {
        Self::new(0.0, obstruction)
    }

    #[must_use]
    pub const fn with_thickness(mut self, thickness_factor: f32) -> Self {
        self.thickness_factor = thickness_factor;
        self
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        !self.occlusion.is_finite()
            || !(0.0..=1.0).contains(&self.occlusion)
            || !self.obstruction.is_finite()
            || !(0.0..=1.0).contains(&self.obstruction)
            || !self.thickness_factor.is_finite()
            || !(0.0..=2.0).contains(&self.thickness_factor)
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            occlusion: sanitize_unit(self.occlusion, 0.0),
            obstruction: sanitize_unit(self.obstruction, 0.0),
            thickness_factor: sanitize_range(self.thickness_factor, 0.0, 2.0, 1.0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MultiObstacleEvaluation {
    pub occlusion: f32,
    pub obstruction: f32,
    pub direct_attenuation_factor: f32,
    pub reverb_send_scale: f32,
    pub obstacle_count: usize,
}

#[must_use]
pub fn aggregate_obstacles(obstacles: &[AudioObstacleSample]) -> MultiObstacleEvaluation {
    if obstacles.is_empty() {
        return MultiObstacleEvaluation {
            occlusion: 0.0,
            obstruction: 0.0,
            direct_attenuation_factor: 0.0,
            reverb_send_scale: 1.0,
            obstacle_count: 0,
        };
    }

    let mut reverb_transmittance = 1.0_f64;
    let mut obstruction_transmittance = 1.0_f64;

    for sample in obstacles {
        let clean = sample.sanitized();
        let eff_occ = f64::from((clean.occlusion * clean.thickness_factor).clamp(0.0, 1.0));
        let eff_obs = f64::from((clean.obstruction * clean.thickness_factor).clamp(0.0, 1.0));
        reverb_transmittance *= 1.0 - eff_occ;
        obstruction_transmittance *= 1.0 - eff_obs;
    }

    let direct_transmittance = (reverb_transmittance * obstruction_transmittance).clamp(0.0, 1.0);
    let occlusion = (1.0 - reverb_transmittance).clamp(0.0, 1.0) as f32;
    let obstruction = (1.0 - obstruction_transmittance).clamp(0.0, 1.0) as f32;
    let direct_attenuation_factor = (1.0 - direct_transmittance).clamp(0.0, 1.0) as f32;
    let reverb_send_scale = reverb_transmittance.clamp(0.0, 1.0) as f32;

    MultiObstacleEvaluation {
        occlusion,
        obstruction,
        direct_attenuation_factor,
        reverb_send_scale,
        obstacle_count: obstacles.len(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionSmoother {
    current_occlusion: f32,
    current_obstruction: f32,
    target_occlusion: f32,
    target_obstruction: f32,
    attack_time_secs: f32,
    release_time_secs: f32,
}

impl Default for OcclusionSmoother {
    fn default() -> Self {
        Self::new(
            0.0,
            0.0,
            DEFAULT_OCCLUSION_ATTACK_SECS,
            DEFAULT_OCCLUSION_RELEASE_SECS,
        )
    }
}

impl OcclusionSmoother {
    #[must_use]
    pub fn new(
        initial_occlusion: f32,
        initial_obstruction: f32,
        attack_time_secs: f32,
        release_time_secs: f32,
    ) -> Self {
        let occ = sanitize_unit(initial_occlusion, 0.0);
        let obs = sanitize_unit(initial_obstruction, 0.0);
        let attack = if attack_time_secs.is_finite() {
            attack_time_secs.clamp(0.0, 5.0)
        } else {
            DEFAULT_OCCLUSION_ATTACK_SECS
        };
        let release = if release_time_secs.is_finite() {
            release_time_secs.clamp(0.0, 5.0)
        } else {
            DEFAULT_OCCLUSION_RELEASE_SECS
        };
        Self {
            current_occlusion: occ,
            current_obstruction: obs,
            target_occlusion: occ,
            target_obstruction: obs,
            attack_time_secs: attack,
            release_time_secs: release,
        }
    }

    #[must_use]
    pub const fn current_occlusion(&self) -> f32 {
        self.current_occlusion
    }

    #[must_use]
    pub const fn current_obstruction(&self) -> f32 {
        self.current_obstruction
    }

    #[must_use]
    pub const fn target_occlusion(&self) -> f32 {
        self.target_occlusion
    }

    #[must_use]
    pub const fn target_obstruction(&self) -> f32 {
        self.target_obstruction
    }

    #[must_use]
    pub fn combined_direct_factor(&self) -> f32 {
        let direct_trans = (1.0 - self.current_occlusion) * (1.0 - self.current_obstruction);
        (1.0 - direct_trans).clamp(0.0, 1.0)
    }

    #[must_use]
    pub fn reverb_send_scale(&self) -> f32 {
        (1.0 - self.current_occlusion).clamp(0.0, 1.0)
    }

    pub fn set_targets(&mut self, occlusion: f32, obstruction: f32) {
        self.target_occlusion = sanitize_unit(occlusion, 0.0);
        self.target_obstruction = sanitize_unit(obstruction, 0.0);
    }

    pub fn snap(&mut self, occlusion: f32, obstruction: f32) {
        let occ = sanitize_unit(occlusion, 0.0);
        let obs = sanitize_unit(obstruction, 0.0);
        self.current_occlusion = occ;
        self.current_obstruction = obs;
        self.target_occlusion = occ;
        self.target_obstruction = obs;
    }

    pub fn step(&mut self, dt_secs: f32) -> (f32, f32) {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return (self.current_occlusion, self.current_obstruction);
        }
        self.current_occlusion = smooth_scalar(
            self.current_occlusion,
            self.target_occlusion,
            dt_secs,
            self.attack_time_secs,
            self.release_time_secs,
        );
        self.current_obstruction = smooth_scalar(
            self.current_obstruction,
            self.target_obstruction,
            dt_secs,
            self.attack_time_secs,
            self.release_time_secs,
        );
        (self.current_occlusion, self.current_obstruction)
    }
}

fn smoothstep(t: f32) -> f32 {
    let x = t.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

fn sanitize_unit(value: f32, nan_fallback: f32) -> f32 {
    if value.is_nan() {
        nan_fallback.clamp(0.0, 1.0)
    } else if value == f32::INFINITY {
        1.0
    } else if value == f32::NEG_INFINITY {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

fn sanitize_range(value: f32, min_val: f32, max_val: f32, nan_fallback: f32) -> f32 {
    if value.is_nan() {
        nan_fallback.clamp(min_val, max_val)
    } else if value == f32::INFINITY {
        max_val
    } else if value == f32::NEG_INFINITY {
        min_val
    } else {
        value.clamp(min_val, max_val)
    }
}

fn smooth_scalar(
    current: f32,
    target: f32,
    dt_secs: f32,
    attack_secs: f32,
    release_secs: f32,
) -> f32 {
    let tau = if target >= current {
        attack_secs
    } else {
        release_secs
    };
    if tau <= 1e-6 {
        return target.clamp(0.0, 1.0);
    }
    let alpha = (1.0 - (-dt_secs / tau).exp()).clamp(0.0, 1.0);
    let next = current + (target - current) * alpha;
    if next.is_finite() {
        next.clamp(0.0, 1.0)
    } else {
        target.clamp(0.0, 1.0)
    }
}
