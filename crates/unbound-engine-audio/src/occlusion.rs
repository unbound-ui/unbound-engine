use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec3};

use crate::command::{
    AudioOcclusionParams, DEFAULT_OCCLUDED_LPF_CUTOFF_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
    MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OcclusionPreset {
    Clear,
    LightFoliage,
    GlassWindow,
    WoodDoor,
    ConcreteWall,
    HeavyMetal,
    UnderwaterMuffled,
}

impl OcclusionPreset {
    pub const ALL: [Self; 7] = [
        Self::Clear,
        Self::LightFoliage,
        Self::GlassWindow,
        Self::WoodDoor,
        Self::ConcreteWall,
        Self::HeavyMetal,
        Self::UnderwaterMuffled,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::LightFoliage => "light_foliage",
            Self::GlassWindow => "glass_window",
            Self::WoodDoor => "wood_door",
            Self::ConcreteWall => "concrete_wall",
            Self::HeavyMetal => "heavy_metal",
            Self::UnderwaterMuffled => "underwater_muffled",
        }
    }

    #[must_use]
    pub const fn obstacle_occlusion_factor(self) -> f32 {
        match self {
            Self::Clear => 0.0,
            Self::LightFoliage => 0.25,
            Self::GlassWindow => 0.55,
            Self::WoodDoor => 0.65,
            Self::ConcreteWall => 0.85,
            Self::HeavyMetal => 0.92,
            Self::UnderwaterMuffled => 0.80,
        }
    }

    #[must_use]
    pub const fn to_occlusion_params(self) -> AudioOcclusionParams {
        match self {
            Self::Clear => AudioOcclusionParams::clear(),
            Self::LightFoliage => AudioOcclusionParams {
                occlusion: 0.25,
                min_gain_scale: 0.65,
                unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                occluded_lpf_hz: 6_500.0,
                curve_exponent: 1.2,
            },
            Self::GlassWindow => AudioOcclusionParams {
                occlusion: 0.55,
                min_gain_scale: 0.35,
                unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                occluded_lpf_hz: 2_200.0,
                curve_exponent: 1.4,
            },
            Self::WoodDoor => AudioOcclusionParams {
                occlusion: 0.65,
                min_gain_scale: 0.30,
                unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                occluded_lpf_hz: 1_500.0,
                curve_exponent: 1.5,
            },
            Self::ConcreteWall => AudioOcclusionParams {
                occlusion: 0.85,
                min_gain_scale: 0.15,
                unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                occluded_lpf_hz: 700.0,
                curve_exponent: 1.7,
            },
            Self::HeavyMetal => AudioOcclusionParams {
                occlusion: 0.92,
                min_gain_scale: 0.10,
                unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                occluded_lpf_hz: 450.0,
                curve_exponent: 1.8,
            },
            Self::UnderwaterMuffled => AudioOcclusionParams {
                occlusion: 0.80,
                min_gain_scale: 0.45,
                unoccluded_lpf_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
                occluded_lpf_hz: 600.0,
                curve_exponent: 1.3,
            },
        }
    }

    #[must_use]
    pub fn evaluate_gain_scale(self) -> f32 {
        self.to_occlusion_params().evaluate_gain_scale()
    }

    #[must_use]
    pub fn evaluate_lpf_cutoff_hz(self) -> f32 {
        self.to_occlusion_params().evaluate_lpf_cutoff_hz()
    }
}

pub const DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS: f32 = 0.06;

pub const DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS: f32 = 0.10;

pub const DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN: f32 = 0.12;

pub const DEFAULT_GRAZING_OCCLUSION_SCALE: f32 = 0.25;

pub const DEFAULT_OCCLUSION_EDGE_EPSILON: f32 = 1e-5;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OcclusionObstacleShape {
    Aabb { min: Vec3, max: Vec3 },
    Sphere { center: Vec3, radius: f32 },
}

impl OcclusionObstacleShape {
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        match *self {
            Self::Aabb { min, max } => {
                !min.is_finite()
                    || !max.is_finite()
                    || min.x > max.x
                    || min.y > max.y
                    || min.z > max.z
            }
            Self::Sphere { center, radius } => {
                !center.is_finite() || !radius.is_finite() || radius < 0.0
            }
        }
    }

    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        match self {
            Self::Aabb { min, max } => {
                if !min.is_finite() || !max.is_finite() {
                    return None;
                }
                Some(Self::Aabb {
                    min: min.min(max),
                    max: min.max(max),
                })
            }
            Self::Sphere { center, radius } => {
                if !center.is_finite() || !radius.is_finite() {
                    return None;
                }
                Some(Self::Sphere {
                    center,
                    radius: radius.max(0.0),
                })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionObstacle {
    pub obstacle_id: u64,
    pub shape: OcclusionObstacleShape,
    pub occlusion_factor: f32,
    pub thickness_scale: f32,
    pub enabled: bool,
}

impl OcclusionObstacle {
    #[must_use]
    pub const fn aabb(obstacle_id: u64, min: Vec3, max: Vec3, occlusion_factor: f32) -> Self {
        Self {
            obstacle_id,
            shape: OcclusionObstacleShape::Aabb { min, max },
            occlusion_factor,
            thickness_scale: 1.0,
            enabled: true,
        }
    }

    #[must_use]
    pub const fn sphere(
        obstacle_id: u64,
        center: Vec3,
        radius: f32,
        occlusion_factor: f32,
    ) -> Self {
        Self {
            obstacle_id,
            shape: OcclusionObstacleShape::Sphere { center, radius },
            occlusion_factor,
            thickness_scale: 1.0,
            enabled: true,
        }
    }

    #[must_use]
    pub const fn with_thickness_scale(mut self, thickness_scale: f32) -> Self {
        self.thickness_scale = thickness_scale;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.shape.has_malformed_params()
            || !self.occlusion_factor.is_finite()
            || !(0.0..=1.0).contains(&self.occlusion_factor)
            || !self.thickness_scale.is_finite()
            || !(0.0..=2.0).contains(&self.thickness_scale)
    }

    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        let clean_shape = self.shape.sanitized()?;
        Some(Self {
            obstacle_id: self.obstacle_id,
            shape: clean_shape,
            occlusion_factor: sanitize_unit(self.occlusion_factor, 0.0),
            thickness_scale: sanitize_range(self.thickness_scale, 0.0, 2.0, 1.0),
            enabled: self.enabled,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionSolverConfig {
    pub unoccluded_lpf_cutoff_hz: f32,
    pub occluded_lpf_cutoff_hz: f32,
    pub min_transmission_gain: f32,
    pub attack_time_secs: f32,
    pub release_time_secs: f32,
    pub grazing_occlusion_scale: f32,
    pub edge_epsilon: f32,
}

impl Default for OcclusionSolverConfig {
    fn default() -> Self {
        Self {
            unoccluded_lpf_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
            occluded_lpf_cutoff_hz: DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
            min_transmission_gain: DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN,
            attack_time_secs: DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS,
            release_time_secs: DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS,
            grazing_occlusion_scale: DEFAULT_GRAZING_OCCLUSION_SCALE,
            edge_epsilon: DEFAULT_OCCLUSION_EDGE_EPSILON,
        }
    }
}

impl OcclusionSolverConfig {
    #[must_use]
    pub fn sanitized(self) -> Self {
        let raw_unocc = sanitize_range(
            self.unoccluded_lpf_cutoff_hz,
            MIN_LPF_CUTOFF_HZ,
            MAX_LPF_CUTOFF_HZ,
            DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        );
        let raw_occ = sanitize_range(
            self.occluded_lpf_cutoff_hz,
            MIN_LPF_CUTOFF_HZ,
            MAX_LPF_CUTOFF_HZ,
            DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
        );
        let occluded_lpf_cutoff_hz = raw_occ.min(raw_unocc);
        let unoccluded_lpf_cutoff_hz = raw_occ.max(raw_unocc);
        Self {
            unoccluded_lpf_cutoff_hz,
            occluded_lpf_cutoff_hz,
            min_transmission_gain: sanitize_unit(
                self.min_transmission_gain,
                DEFAULT_OCCLUSION_MIN_TRANSMISSION_GAIN,
            ),
            attack_time_secs: sanitize_range(
                self.attack_time_secs,
                0.0,
                5.0,
                DEFAULT_OCCLUSION_SOLVER_ATTACK_SECS,
            ),
            release_time_secs: sanitize_range(
                self.release_time_secs,
                0.0,
                5.0,
                DEFAULT_OCCLUSION_SOLVER_RELEASE_SECS,
            ),
            grazing_occlusion_scale: sanitize_unit(
                self.grazing_occlusion_scale,
                DEFAULT_GRAZING_OCCLUSION_SCALE,
            ),
            edge_epsilon: sanitize_range(
                self.edge_epsilon,
                0.0,
                1e-2,
                DEFAULT_OCCLUSION_EDGE_EPSILON,
            ),
        }
    }

    #[must_use]
    pub fn transmission_gain_for(self, occlusion: f32) -> f32 {
        let clean = self.sanitized();
        let occ = sanitize_unit(occlusion, 0.0);
        let gain = 1.0 - occ * (1.0 - clean.min_transmission_gain);
        gain.clamp(clean.min_transmission_gain, 1.0)
    }

    #[must_use]
    pub fn lpf_cutoff_hz_for(self, occlusion: f32) -> f32 {
        let clean = self.sanitized();
        let occ = sanitize_unit(occlusion, 0.0);
        if occ <= 0.0 {
            return clean.unoccluded_lpf_cutoff_hz;
        }
        if occ >= 1.0 {
            return clean.occluded_lpf_cutoff_hz;
        }
        let hi = f64::from(clean.unoccluded_lpf_cutoff_hz);
        let lo = f64::from(clean.occluded_lpf_cutoff_hz);
        let ratio = (lo / hi).clamp(1e-6, 1.0);
        let cutoff = hi * ratio.powf(f64::from(occ));
        if cutoff.is_finite() {
            (cutoff as f32).clamp(clean.occluded_lpf_cutoff_hz, clean.unoccluded_lpf_cutoff_hz)
        } else {
            clean.occluded_lpf_cutoff_hz
        }
    }

    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.unoccluded_lpf_cutoff_hz);
        hasher.write_f32(self.occluded_lpf_cutoff_hz);
        hasher.write_f32(self.min_transmission_gain);
        hasher.write_f32(self.attack_time_secs);
        hasher.write_f32(self.release_time_secs);
        hasher.write_f32(self.grazing_occlusion_scale);
        hasher.write_f32(self.edge_epsilon);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionRayHit {
    pub obstacle_id: u64,
    pub entry_t: f32,
    pub exit_t: f32,
    pub penetration_meters: f32,
    pub grazing: bool,
    pub effective_occlusion: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionEvaluation {
    pub occlusion: f32,
    pub transmission_gain: f32,
    pub lpf_cutoff_hz: f32,
    pub hit_count: usize,
    pub grazing_hit_count: usize,
    pub total_penetration_meters: f32,
    pub sanitized_input: bool,
}

fn trace_occlusion_ray_core(
    source: Vec3,
    listener: Vec3,
    obstacles: &[OcclusionObstacle],
    config: OcclusionSolverConfig,
    mut hits_out: Option<&mut Vec<OcclusionRayHit>>,
) -> OcclusionEvaluation {
    if let Some(hits) = hits_out.as_deref_mut() {
        hits.clear();
    }
    let clean_cfg = config.sanitized();
    if !source.is_finite() || !listener.is_finite() {
        return OcclusionEvaluation {
            occlusion: 0.0,
            transmission_gain: 1.0,
            lpf_cutoff_hz: clean_cfg.unoccluded_lpf_cutoff_hz,
            hit_count: 0,
            grazing_hit_count: 0,
            total_penetration_meters: 0.0,
            sanitized_input: true,
        };
    }

    let dx = f64::from(listener.x) - f64::from(source.x);
    let dy = f64::from(listener.y) - f64::from(source.y);
    let dz = f64::from(listener.z) - f64::from(source.z);
    let segment_len = (dx * dx + dy * dy + dz * dz).sqrt();
    if !segment_len.is_finite() || segment_len <= 1e-6 {
        return OcclusionEvaluation {
            occlusion: 0.0,
            transmission_gain: 1.0,
            lpf_cutoff_hz: clean_cfg.unoccluded_lpf_cutoff_hz,
            hit_count: 0,
            grazing_hit_count: 0,
            total_penetration_meters: 0.0,
            sanitized_input: !segment_len.is_finite(),
        };
    }

    let origin = [
        f64::from(source.x),
        f64::from(source.y),
        f64::from(source.z),
    ];
    let dir = [dx, dy, dz];
    let eps = f64::from(clean_cfg.edge_epsilon);

    let mut transmittance = 1.0_f64;
    let mut hit_count = 0_usize;
    let mut grazing_hit_count = 0_usize;
    let mut total_penetration = 0.0_f64;
    let mut sanitized_input = false;

    for obstacle in obstacles {
        if !obstacle.enabled {
            continue;
        }
        if obstacle.has_malformed_params() {
            sanitized_input = true;
        }
        let Some(clean_obs) = obstacle.sanitized() else {
            sanitized_input = true;
            continue;
        };

        let intersection = match clean_obs.shape {
            OcclusionObstacleShape::Aabb { min, max } => {
                intersect_segment_aabb(origin, dir, min, max, eps)
            }
            OcclusionObstacleShape::Sphere { center, radius } => {
                intersect_segment_sphere(origin, dir, center, radius, eps)
            }
        };

        let Some((entry_t, exit_t)) = intersection else {
            continue;
        };

        let penetration = ((exit_t - entry_t).max(0.0)) * segment_len;
        let grazing = penetration <= eps;
        let raw_occ = (clean_obs.occlusion_factor * clean_obs.thickness_scale).clamp(0.0, 1.0);
        let eff_occ = if grazing {
            grazing_hit_count += 1;
            (raw_occ * clean_cfg.grazing_occlusion_scale).clamp(0.0, 1.0)
        } else {
            raw_occ
        };

        transmittance *= 1.0 - f64::from(eff_occ);
        total_penetration += penetration;
        hit_count += 1;

        if let Some(hits) = hits_out.as_deref_mut() {
            hits.push(OcclusionRayHit {
                obstacle_id: clean_obs.obstacle_id,
                entry_t: entry_t as f32,
                exit_t: exit_t as f32,
                penetration_meters: penetration as f32,
                grazing,
                effective_occlusion: eff_occ,
            });
        }
    }

    let occlusion = (1.0 - transmittance).clamp(0.0, 1.0) as f32;
    let transmission_gain = clean_cfg.transmission_gain_for(occlusion);
    let lpf_cutoff_hz = clean_cfg.lpf_cutoff_hz_for(occlusion);

    OcclusionEvaluation {
        occlusion,
        transmission_gain,
        lpf_cutoff_hz,
        hit_count,
        grazing_hit_count,
        total_penetration_meters: total_penetration as f32,
        sanitized_input,
    }
}

#[must_use]
pub fn trace_occlusion_ray(
    source: Vec3,
    listener: Vec3,
    obstacles: &[OcclusionObstacle],
    config: OcclusionSolverConfig,
) -> (OcclusionEvaluation, Vec<OcclusionRayHit>) {
    let mut hits = Vec::new();
    let eval = trace_occlusion_ray_core(source, listener, obstacles, config, Some(&mut hits));
    (eval, hits)
}

#[must_use]
pub fn trace_occlusion_ray_into(
    source: Vec3,
    listener: Vec3,
    obstacles: &[OcclusionObstacle],
    config: OcclusionSolverConfig,
    hits_out: &mut Vec<OcclusionRayHit>,
) -> OcclusionEvaluation {
    trace_occlusion_ray_core(source, listener, obstacles, config, Some(hits_out))
}

#[must_use]
pub fn evaluate_occlusion_ray(
    source: Vec3,
    listener: Vec3,
    obstacles: &[OcclusionObstacle],
    config: OcclusionSolverConfig,
) -> OcclusionEvaluation {
    trace_occlusion_ray_core(source, listener, obstacles, config, None)
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct OcclusionSolverPieSnapshot {
    config: OcclusionSolverConfig,
    current_occlusion: f32,
    target_occlusion: f32,
    current_transmission_gain: f32,
    current_lpf_cutoff_hz: f32,
    last_hit_count: usize,
    last_grazing_hit_count: usize,
    last_total_penetration_meters: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OcclusionRaySolver {
    config: OcclusionSolverConfig,
    current_occlusion: f32,
    target_occlusion: f32,
    current_transmission_gain: f32,
    current_lpf_cutoff_hz: f32,
    last_hit_count: usize,
    last_grazing_hit_count: usize,
    last_total_penetration_meters: f32,
    pie_snapshot: Option<OcclusionSolverPieSnapshot>,
}

impl Default for OcclusionRaySolver {
    fn default() -> Self {
        Self::new(OcclusionSolverConfig::default())
    }
}

impl OcclusionRaySolver {
    #[must_use]
    pub fn new(config: OcclusionSolverConfig) -> Self {
        let clean = config.sanitized();
        Self {
            config: clean,
            current_occlusion: 0.0,
            target_occlusion: 0.0,
            current_transmission_gain: clean.transmission_gain_for(0.0),
            current_lpf_cutoff_hz: clean.lpf_cutoff_hz_for(0.0),
            last_hit_count: 0,
            last_grazing_hit_count: 0,
            last_total_penetration_meters: 0.0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> OcclusionSolverConfig {
        self.config
    }

    pub fn set_config(&mut self, config: OcclusionSolverConfig) {
        self.config = config.sanitized();
        self.current_transmission_gain = self.config.transmission_gain_for(self.current_occlusion);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(self.current_occlusion);
    }

    #[must_use]
    pub const fn current_occlusion(&self) -> f32 {
        self.current_occlusion
    }

    #[must_use]
    pub const fn target_occlusion(&self) -> f32 {
        self.target_occlusion
    }

    #[must_use]
    pub const fn current_transmission_gain(&self) -> f32 {
        self.current_transmission_gain
    }

    #[must_use]
    pub const fn current_lpf_cutoff_hz(&self) -> f32 {
        self.current_lpf_cutoff_hz
    }

    #[must_use]
    pub const fn last_hit_count(&self) -> usize {
        self.last_hit_count
    }

    #[must_use]
    pub const fn last_grazing_hit_count(&self) -> usize {
        self.last_grazing_hit_count
    }

    pub fn snap(&mut self, occlusion: f32) {
        let occ = sanitize_unit(occlusion, 0.0);
        self.current_occlusion = occ;
        self.target_occlusion = occ;
        self.current_transmission_gain = self.config.transmission_gain_for(occ);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(occ);
    }

    pub fn reset_runtime(&mut self) {
        self.current_occlusion = 0.0;
        self.target_occlusion = 0.0;
        self.current_transmission_gain = self.config.transmission_gain_for(0.0);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(0.0);
        self.last_hit_count = 0;
        self.last_grazing_hit_count = 0;
        self.last_total_penetration_meters = 0.0;
    }

    #[must_use]
    pub fn is_runtime_clean(&self) -> bool {
        self.current_occlusion == 0.0
            && self.target_occlusion == 0.0
            && self.last_hit_count == 0
            && self.last_grazing_hit_count == 0
            && self.last_total_penetration_meters == 0.0
    }

    pub fn step_ray(
        &mut self,
        source: Vec3,
        listener: Vec3,
        obstacles: &[OcclusionObstacle],
        dt_secs: f32,
    ) -> OcclusionEvaluation {
        let raw_eval = evaluate_occlusion_ray(source, listener, obstacles, self.config);
        self.last_hit_count = raw_eval.hit_count;
        self.last_grazing_hit_count = raw_eval.grazing_hit_count;
        self.last_total_penetration_meters = raw_eval.total_penetration_meters;

        let mut smoothed = self.step_target(raw_eval.occlusion, dt_secs);
        smoothed.hit_count = raw_eval.hit_count;
        smoothed.grazing_hit_count = raw_eval.grazing_hit_count;
        smoothed.total_penetration_meters = raw_eval.total_penetration_meters;
        smoothed.sanitized_input = smoothed.sanitized_input || raw_eval.sanitized_input;
        smoothed
    }

    pub fn step_target(&mut self, target_occlusion: f32, dt_secs: f32) -> OcclusionEvaluation {
        let target_bad = !target_occlusion.is_finite() || !(0.0..=1.0).contains(&target_occlusion);
        let dt_bad = !dt_secs.is_finite() || dt_secs < 0.0;

        let clean_target = sanitize_unit(target_occlusion, 0.0);
        self.target_occlusion = clean_target;

        if !dt_bad && dt_secs > 0.0 {
            let tau = if clean_target >= self.current_occlusion {
                self.config.attack_time_secs
            } else {
                self.config.release_time_secs
            };
            if tau <= 1e-6 {
                self.current_occlusion = clean_target;
            } else {
                let alpha = (1.0 - (-dt_secs / tau).exp()).clamp(0.0, 1.0);
                let next = self.current_occlusion + (clean_target - self.current_occlusion) * alpha;
                self.current_occlusion = if next.is_finite() {
                    next.clamp(0.0, 1.0)
                } else {
                    clean_target
                };
            }
        }

        self.current_transmission_gain = self.config.transmission_gain_for(self.current_occlusion);
        self.current_lpf_cutoff_hz = self.config.lpf_cutoff_hz_for(self.current_occlusion);

        OcclusionEvaluation {
            occlusion: self.current_occlusion,
            transmission_gain: self.current_transmission_gain,
            lpf_cutoff_hz: self.current_lpf_cutoff_hz,
            hit_count: self.last_hit_count,
            grazing_hit_count: self.last_grazing_hit_count,
            total_penetration_meters: self.last_total_penetration_meters,
            sanitized_input: target_bad || dt_bad,
        }
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.config.write_to_hasher(&mut hasher);
        hasher.write_f32(self.current_occlusion);
        hasher.write_f32(self.target_occlusion);
        hasher.write_f32(self.current_transmission_gain);
        hasher.write_f32(self.current_lpf_cutoff_hz);
        hasher.write_u64(self.last_hit_count as u64);
        hasher.write_u64(self.last_grazing_hit_count as u64);
        hasher.write_f32(self.last_total_penetration_meters);
        hasher.finalize()
    }
}

impl PieParticipant for OcclusionRaySolver {
    fn participant_name(&self) -> &'static str {
        "audio_occlusion_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(OcclusionSolverPieSnapshot {
            config: self.config,
            current_occlusion: self.current_occlusion,
            target_occlusion: self.target_occlusion,
            current_transmission_gain: self.current_transmission_gain,
            current_lpf_cutoff_hz: self.current_lpf_cutoff_hz,
            last_hit_count: self.last_hit_count,
            last_grazing_hit_count: self.last_grazing_hit_count,
            last_total_penetration_meters: self.last_total_penetration_meters,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.current_occlusion = saved.current_occlusion;
            self.target_occlusion = saved.target_occlusion;
            self.current_transmission_gain = saved.current_transmission_gain;
            self.current_lpf_cutoff_hz = saved.current_lpf_cutoff_hz;
            self.last_hit_count = saved.last_hit_count;
            self.last_grazing_hit_count = saved.last_grazing_hit_count;
            self.last_total_penetration_meters = saved.last_total_penetration_meters;
        } else {
            self.reset_runtime();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_hash_blake3()
    }
}

fn intersect_segment_aabb(
    origin: [f64; 3],
    dir: [f64; 3],
    min: Vec3,
    max: Vec3,
    eps: f64,
) -> Option<(f64, f64)> {
    let bmin = [f64::from(min.x), f64::from(min.y), f64::from(min.z)];
    let bmax = [f64::from(max.x), f64::from(max.y), f64::from(max.z)];

    let mut t_min = 0.0_f64;
    let mut t_max = 1.0_f64;

    for axis in 0..3 {
        let d = dir[axis];
        if d.abs() <= 1e-12 {
            if origin[axis] < bmin[axis] - eps || origin[axis] > bmax[axis] + eps {
                return None;
            }
        } else {
            let inv_d = 1.0 / d;
            let mut t0 = (bmin[axis] - origin[axis]) * inv_d;
            let mut t1 = (bmax[axis] - origin[axis]) * inv_d;
            if t0 > t1 {
                std::mem::swap(&mut t0, &mut t1);
            }
            t_min = t_min.max(t0);
            t_max = t_max.min(t1);
            if t_max < t_min - eps {
                return None;
            }
        }
    }

    if t_max < 0.0 || t_min > 1.0 {
        return None;
    }

    let entry = t_min.clamp(0.0, 1.0);
    let exit = t_max.clamp(0.0, 1.0).max(entry);
    Some((entry, exit))
}

fn intersect_segment_sphere(
    origin: [f64; 3],
    dir: [f64; 3],
    center: Vec3,
    radius: f32,
    eps: f64,
) -> Option<(f64, f64)> {
    let r = f64::from(radius);
    if r <= 0.0 {
        return None;
    }

    let oc = [
        origin[0] - f64::from(center.x),
        origin[1] - f64::from(center.y),
        origin[2] - f64::from(center.z),
    ];
    let a = dir[0] * dir[0] + dir[1] * dir[1] + dir[2] * dir[2];
    if a <= 1e-18 {
        return None;
    }
    let b = 2.0 * (oc[0] * dir[0] + oc[1] * dir[1] + oc[2] * dir[2]);
    let c = oc[0] * oc[0] + oc[1] * oc[1] + oc[2] * oc[2] - r * r;
    let disc = b * b - 4.0 * a * c;

    if disc < 0.0 {
        let t_closest = (-b / (2.0 * a)).clamp(0.0, 1.0);
        let px = oc[0] + t_closest * dir[0];
        let py = oc[1] + t_closest * dir[1];
        let pz = oc[2] + t_closest * dir[2];
        let dist = (px * px + py * py + pz * pz).sqrt();
        if dist <= r + eps {
            return Some((t_closest, t_closest));
        }
        return None;
    }

    let sqrt_d = disc.sqrt();
    let t0 = (-b - sqrt_d) / (2.0 * a);
    let t1 = (-b + sqrt_d) / (2.0 * a);

    if t1 < 0.0 || t0 > 1.0 {
        return None;
    }

    let entry = t0.clamp(0.0, 1.0);
    let exit = t1.clamp(0.0, 1.0).max(entry);
    Some((entry, exit))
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
