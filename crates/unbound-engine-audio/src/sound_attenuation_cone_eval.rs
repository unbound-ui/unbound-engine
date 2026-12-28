use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const SOUND_ATTENUATION_CONE_EVAL_HASH_DOMAIN: &[u8] =
    b"unbound.audio.sound_attenuation_cone_eval.v1";
pub const MAX_ATTENUATION_GAIN_BPS: u32 = 10_000;
pub const CONE_COS_BPS_SCALE: i32 = 10_000;
pub const DEFAULT_MIN_DIST_MM: u32 = 1_000;
pub const DEFAULT_MAX_DIST_MM: u32 = 50_000;
pub const DEFAULT_AIR_ABSORPTION_START_MM: u32 = 10_000;
pub const DEFAULT_MIN_LPF_CUTOFF_HZ: u32 = 1_200;
pub const DEFAULT_MAX_LPF_CUTOFF_HZ: u32 = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct EmitterId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AttenuationProfileId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum RolloffCurve {
    Linear,
    #[default]
    InverseDistance,
    QuadraticSmooth,
}

impl RolloffCurve {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Linear => 0,
            Self::InverseDistance => 1,
            Self::QuadraticSmooth => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttenuationConeProfile {
    pub profile_id: AttenuationProfileId,
    pub min_dist_mm: u32,
    pub max_dist_mm: u32,
    pub rolloff: RolloffCurve,
    pub inner_cone_cos_bps: i32,
    pub outer_cone_cos_bps: i32,
    pub outer_cone_gain_bps: u32,
    pub air_absorption_start_mm: u32,
    pub min_lpf_cutoff_hz: u32,
    pub max_lpf_cutoff_hz: u32,
}

impl AttenuationConeProfile {
    #[must_use]
    pub const fn default_omnidirectional(profile_id: AttenuationProfileId) -> Self {
        Self {
            profile_id,
            min_dist_mm: DEFAULT_MIN_DIST_MM,
            max_dist_mm: DEFAULT_MAX_DIST_MM,
            rolloff: RolloffCurve::InverseDistance,
            inner_cone_cos_bps: -CONE_COS_BPS_SCALE,
            outer_cone_cos_bps: -CONE_COS_BPS_SCALE,
            outer_cone_gain_bps: MAX_ATTENUATION_GAIN_BPS,
            air_absorption_start_mm: DEFAULT_AIR_ABSORPTION_START_MM,
            min_lpf_cutoff_hz: DEFAULT_MIN_LPF_CUTOFF_HZ,
            max_lpf_cutoff_hz: DEFAULT_MAX_LPF_CUTOFF_HZ,
        }
    }
}

impl Default for AttenuationConeProfile {
    fn default() -> Self {
        Self::default_omnidirectional(AttenuationProfileId(0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConeEvalInput {
    pub emitter_id: EmitterId,
    pub profile_id: AttenuationProfileId,
    pub emitter_pos_mm: [i64; 3],
    pub emitter_forward_bps: [i32; 3],
    pub listener_pos_mm: [i64; 3],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ConeEvalOutput {
    pub distance_mm: u64,
    pub distance_gain_bps: u32,
    pub cone_gain_bps: u32,
    pub combined_gain_bps: u32,
    pub lpf_cutoff_hz: u32,
    pub audible: bool,
}

#[derive(Debug, Clone)]
struct EvaluatorPieSnapshot {
    profiles: BTreeMap<AttenuationProfileId, AttenuationConeProfile>,
    last_outputs: BTreeMap<EmitterId, ConeEvalOutput>,
}

#[derive(Debug, Clone, Default)]
pub struct SoundAttenuationConeEvaluator {
    profiles: BTreeMap<AttenuationProfileId, AttenuationConeProfile>,
    last_outputs: BTreeMap<EmitterId, ConeEvalOutput>,
    pie_snapshot: Option<EvaluatorPieSnapshot>,
}

impl SoundAttenuationConeEvaluator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            profiles: BTreeMap::new(),
            last_outputs: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn register_profile(&mut self, profile: AttenuationConeProfile) {
        self.profiles.insert(profile.profile_id, profile);
    }

    #[must_use]
    pub fn profile(&self, profile_id: AttenuationProfileId) -> Option<AttenuationConeProfile> {
        self.profiles.get(&profile_id).copied()
    }

    #[must_use]
    pub fn registered_profile_count(&self) -> usize {
        self.profiles.len()
    }

    #[must_use]
    pub fn tracked_emitter_count(&self) -> usize {
        self.last_outputs.len()
    }

    pub fn evaluate(&mut self, input: ConeEvalInput) -> ConeEvalOutput {
        let profile = self
            .profiles
            .get(&input.profile_id)
            .copied()
            .unwrap_or_else(|| AttenuationConeProfile::default_omnidirectional(input.profile_id));

        let output = evaluate_with_profile(input, profile);
        self.last_outputs.insert(input.emitter_id, output);
        output
    }

    #[must_use]
    pub fn last_output(&self, emitter_id: EmitterId) -> Option<ConeEvalOutput> {
        self.last_outputs.get(&emitter_id).copied()
    }

    pub fn remove_emitter(&mut self, emitter_id: EmitterId) -> bool {
        self.last_outputs.remove(&emitter_id).is_some()
    }

    pub fn reset_for_pie(&mut self) {
        self.last_outputs.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SOUND_ATTENUATION_CONE_EVAL_HASH_DOMAIN);

        hasher.write_u64(self.profiles.len() as u64);
        for (&profile_id, profile) in &self.profiles {
            hasher.write_u32(profile_id.0);
            hasher.write_u32(profile.min_dist_mm);
            hasher.write_u32(profile.max_dist_mm);
            hasher.write_u32(profile.rolloff.discriminant());
            hasher.write_i32(profile.inner_cone_cos_bps);
            hasher.write_i32(profile.outer_cone_cos_bps);
            hasher.write_u32(profile.outer_cone_gain_bps);
            hasher.write_u32(profile.air_absorption_start_mm);
            hasher.write_u32(profile.min_lpf_cutoff_hz);
            hasher.write_u32(profile.max_lpf_cutoff_hz);
        }

        hasher.write_u64(self.last_outputs.len() as u64);
        for (&emitter_id, output) in &self.last_outputs {
            hasher.write_u64(emitter_id.0);
            hasher.write_u64(output.distance_mm);
            hasher.write_u32(output.distance_gain_bps);
            hasher.write_u32(output.cone_gain_bps);
            hasher.write_u32(output.combined_gain_bps);
            hasher.write_u32(output.lpf_cutoff_hz);
            hasher.write_bool(output.audible);
        }

        hasher.finalize()
    }
}

impl PieParticipant for SoundAttenuationConeEvaluator {
    fn participant_name(&self) -> &'static str {
        "sound_attenuation_cone_eval"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(EvaluatorPieSnapshot {
            profiles: self.profiles.clone(),
            last_outputs: self.last_outputs.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.profiles = snapshot.profiles;
            self.last_outputs = snapshot.last_outputs;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
fn evaluate_with_profile(input: ConeEvalInput, profile: AttenuationConeProfile) -> ConeEvalOutput {
    let dx = i128::from(input.listener_pos_mm[0]) - i128::from(input.emitter_pos_mm[0]);
    let dy = i128::from(input.listener_pos_mm[1]) - i128::from(input.emitter_pos_mm[1]);
    let dz = i128::from(input.listener_pos_mm[2]) - i128::from(input.emitter_pos_mm[2]);

    let dist_u128 = euclidean_distance_u128(dx, dy, dz);
    let distance_mm = u64::try_from(dist_u128).unwrap_or(u64::MAX);

    let distance_gain_bps = compute_distance_gain_bps(
        distance_mm,
        profile.min_dist_mm,
        profile.max_dist_mm,
        profile.rolloff,
    );
    let cone_gain_bps =
        compute_cone_gain_bps([dx, dy, dz], dist_u128, input.emitter_forward_bps, &profile);
    let combined_gain_bps = ((u64::from(distance_gain_bps) * u64::from(cone_gain_bps))
        / u64::from(MAX_ATTENUATION_GAIN_BPS)) as u32;
    let lpf_cutoff_hz = compute_air_absorption_lpf_hz(
        distance_mm,
        profile.air_absorption_start_mm,
        profile.max_dist_mm,
        profile.min_lpf_cutoff_hz,
        profile.max_lpf_cutoff_hz,
    );
    let audible = distance_gain_bps > 0 && combined_gain_bps > 0;

    ConeEvalOutput {
        distance_mm,
        distance_gain_bps,
        cone_gain_bps,
        combined_gain_bps,
        lpf_cutoff_hz,
        audible,
    }
}

#[must_use]
fn euclidean_distance_u128(dx: i128, dy: i128, dz: i128) -> u128 {
    let ax = dx.unsigned_abs();
    let ay = dy.unsigned_abs();
    let az = dz.unsigned_abs();
    let max_coord = ax.max(ay).max(az);
    if max_coord == 0 {
        return 0;
    }
    if max_coord <= (1_u128 << 62) {
        let sum_sq = ax * ax + ay * ay + az * az;
        return sum_sq.isqrt();
    }
    let sx = ax >> 2;
    let sy = ay >> 2;
    let sz = az >> 2;
    let sum_sq = sx * sx + sy * sy + sz * sz;
    sum_sq.isqrt() << 2
}

#[must_use]
fn compute_distance_gain_bps(
    distance_mm: u64,
    min_dist_mm: u32,
    max_dist_mm: u32,
    rolloff: RolloffCurve,
) -> u32 {
    let max_dist = u64::from(max_dist_mm);
    if distance_mm >= max_dist {
        return 0;
    }
    let eff_min = u64::from(min_dist_mm.min(max_dist_mm));
    if distance_mm <= eff_min {
        return MAX_ATTENUATION_GAIN_BPS;
    }

    let span = u128::from(max_dist - eff_min);
    let offset = u128::from(distance_mm - eff_min);
    let remaining = span - offset;
    let scale = u128::from(MAX_ATTENUATION_GAIN_BPS);

    let gain = match rolloff {
        RolloffCurve::Linear => (scale * remaining) / span,
        RolloffCurve::InverseDistance => {
            let ref_dist = u128::from(eff_min.max(1));
            let d = u128::from(distance_mm);
            let m = u128::from(max_dist);
            if m <= ref_dist {
                scale
            } else {
                let denom = d * (m - ref_dist);
                (scale * ref_dist * (m - d)) / denom
            }
        }
        RolloffCurve::QuadraticSmooth => {
            let span_sq = span * span;
            if offset * 2 <= span {
                scale - ((scale * 2) * offset * offset) / span_sq
            } else {
                ((scale * 2) * remaining * remaining) / span_sq
            }
        }
    };

    gain.min(scale) as u32
}

#[must_use]
fn compute_cone_gain_bps(
    delta: [i128; 3],
    dist_u128: u128,
    emitter_forward_bps: [i32; 3],
    profile: &AttenuationConeProfile,
) -> u32 {
    if dist_u128 == 0 {
        return MAX_ATTENUATION_GAIN_BPS;
    }

    let fx = i128::from(emitter_forward_bps[0]);
    let fy = i128::from(emitter_forward_bps[1]);
    let fz = i128::from(emitter_forward_bps[2]);
    let fwd_sq = fx.unsigned_abs() * fx.unsigned_abs()
        + fy.unsigned_abs() * fy.unsigned_abs()
        + fz.unsigned_abs() * fz.unsigned_abs();
    if fwd_sq == 0 {
        return MAX_ATTENUATION_GAIN_BPS;
    }

    let fwd_len = fwd_sq.isqrt().max(1);
    let denom = fwd_len.saturating_mul(dist_u128).max(1);
    let dot = fx * delta[0] + fy * delta[1] + fz * delta[2];
    let cos_scale = u128::from(CONE_COS_BPS_SCALE as u32);
    let abs_cos = (dot.unsigned_abs().saturating_mul(cos_scale) / denom).min(cos_scale) as i32;
    let cos_bps = if dot < 0 { -abs_cos } else { abs_cos };

    let clamped_inner = profile
        .inner_cone_cos_bps
        .clamp(-CONE_COS_BPS_SCALE, CONE_COS_BPS_SCALE);
    let clamped_outer = profile
        .outer_cone_cos_bps
        .clamp(-CONE_COS_BPS_SCALE, CONE_COS_BPS_SCALE);
    let eff_inner = clamped_inner.max(clamped_outer);
    let eff_outer = clamped_inner.min(clamped_outer);
    let outer_gain = profile.outer_cone_gain_bps.min(MAX_ATTENUATION_GAIN_BPS);

    if cos_bps >= eff_inner {
        return MAX_ATTENUATION_GAIN_BPS;
    }
    if cos_bps <= eff_outer {
        return outer_gain;
    }

    let span = u128::from((eff_inner - eff_outer) as u32);
    let pos = u128::from((cos_bps - eff_outer) as u32);
    let gain_span = u128::from(MAX_ATTENUATION_GAIN_BPS - outer_gain);
    let delta = ((gain_span * pos) / span) as u32;
    outer_gain
        .saturating_add(delta)
        .min(MAX_ATTENUATION_GAIN_BPS)
}

#[must_use]
fn compute_air_absorption_lpf_hz(
    distance_mm: u64,
    air_absorption_start_mm: u32,
    max_dist_mm: u32,
    min_lpf_cutoff_hz: u32,
    max_lpf_cutoff_hz: u32,
) -> u32 {
    let low_hz = min_lpf_cutoff_hz.min(max_lpf_cutoff_hz);
    let high_hz = min_lpf_cutoff_hz.max(max_lpf_cutoff_hz);
    if low_hz == high_hz {
        return low_hz;
    }

    let start = u64::from(air_absorption_start_mm);
    let end = u64::from(max_dist_mm);
    if distance_mm <= start {
        return high_hz;
    }
    if end <= start || distance_mm >= end {
        return low_hz;
    }

    let span = u128::from(end - start);
    let remaining = u128::from(end - distance_mm);
    let hz_span = u128::from(high_hz - low_hz);
    let offset = ((hz_span * remaining) / span) as u32;
    low_hz.saturating_add(offset).clamp(low_hz, high_hz)
}

#[cfg(test)]
mod tests {
    use super::{
        AttenuationConeProfile, AttenuationProfileId, CONE_COS_BPS_SCALE, ConeEvalInput, EmitterId,
        MAX_ATTENUATION_GAIN_BPS, RolloffCurve, SoundAttenuationConeEvaluator,
    };
    use unbound_engine_core::PieParticipant;

    fn directional_profile(rolloff: RolloffCurve) -> AttenuationConeProfile {
        AttenuationConeProfile {
            profile_id: AttenuationProfileId(1),
            min_dist_mm: 2_000,
            max_dist_mm: 20_000,
            rolloff,
            inner_cone_cos_bps: 8_660,
            outer_cone_cos_bps: 0,
            outer_cone_gain_bps: 2_000,
            air_absorption_start_mm: 5_000,
            min_lpf_cutoff_hz: 1_500,
            max_lpf_cutoff_hz: 18_000,
        }
    }

    #[test]
    fn distance_rolloff_curves_are_monotonic_and_respect_endpoints() {
        for rolloff in [
            RolloffCurve::Linear,
            RolloffCurve::InverseDistance,
            RolloffCurve::QuadraticSmooth,
        ] {
            let mut eval = SoundAttenuationConeEvaluator::new();
            eval.register_profile(directional_profile(rolloff));

            let mut prev_gain = MAX_ATTENUATION_GAIN_BPS;
            for dist in (0_i64..=24_000).step_by(500) {
                let out = eval.evaluate(ConeEvalInput {
                    emitter_id: EmitterId(1),
                    profile_id: AttenuationProfileId(1),
                    emitter_pos_mm: [0, 0, 0],
                    emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
                    listener_pos_mm: [dist, 0, 0],
                });
                assert_eq!(out.distance_mm, dist as u64);
                assert_eq!(out.cone_gain_bps, MAX_ATTENUATION_GAIN_BPS);
                assert!(out.distance_gain_bps <= prev_gain);
                if dist <= 2_000 {
                    assert_eq!(out.distance_gain_bps, MAX_ATTENUATION_GAIN_BPS);
                    assert!(out.audible);
                }
                if dist >= 20_000 {
                    assert_eq!(out.distance_gain_bps, 0);
                    assert_eq!(out.combined_gain_bps, 0);
                    assert!(!out.audible);
                }
                prev_gain = out.distance_gain_bps;
            }
        }
    }

    #[test]
    fn degenerate_geometry_and_inverted_ranges_never_panic() {
        let mut eval = SoundAttenuationConeEvaluator::new();
        eval.register_profile(AttenuationConeProfile {
            profile_id: AttenuationProfileId(9),
            min_dist_mm: 15_000,
            max_dist_mm: 5_000,
            rolloff: RolloffCurve::InverseDistance,
            inner_cone_cos_bps: -2_000,
            outer_cone_cos_bps: 7_000,
            outer_cone_gain_bps: 30_000,
            air_absorption_start_mm: 9_000,
            min_lpf_cutoff_hz: 16_000,
            max_lpf_cutoff_hz: 2_000,
        });

        let coincident = eval.evaluate(ConeEvalInput {
            emitter_id: EmitterId(1),
            profile_id: AttenuationProfileId(9),
            emitter_pos_mm: [100, -200, 300],
            emitter_forward_bps: [0, 0, 0],
            listener_pos_mm: [100, -200, 300],
        });
        assert_eq!(coincident.distance_mm, 0);
        assert_eq!(coincident.distance_gain_bps, MAX_ATTENUATION_GAIN_BPS);
        assert_eq!(coincident.cone_gain_bps, MAX_ATTENUATION_GAIN_BPS);
        assert_eq!(coincident.lpf_cutoff_hz, 16_000);
        assert!(coincident.audible);

        let extreme = eval.evaluate(ConeEvalInput {
            emitter_id: EmitterId(2),
            profile_id: AttenuationProfileId(9),
            emitter_pos_mm: [i64::MIN, i64::MIN, i64::MIN],
            emitter_forward_bps: [i32::MAX, i32::MIN, i32::MAX],
            listener_pos_mm: [i64::MAX, i64::MAX, i64::MAX],
        });
        assert_eq!(extreme.distance_gain_bps, 0);
        assert!(!extreme.audible);
        assert!((2_000..=16_000).contains(&extreme.lpf_cutoff_hz));
    }

    #[test]
    fn pie_reset_and_snapshot_restore_preserve_exact_state_hash() {
        let mut eval = SoundAttenuationConeEvaluator::new();
        eval.register_profile(directional_profile(RolloffCurve::QuadraticSmooth));
        let baseline = eval.state_hash();
        eval.capture_pie_snapshot();

        let _ = eval.evaluate(ConeEvalInput {
            emitter_id: EmitterId(42),
            profile_id: AttenuationProfileId(1),
            emitter_pos_mm: [0, 0, 0],
            emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
            listener_pos_mm: [8_000, 3_000, 0],
        });
        assert_ne!(eval.state_hash(), baseline);
        assert!(eval.last_output(EmitterId(42)).is_some());

        eval.reset_for_pie();
        assert_eq!(eval.state_hash(), baseline);
        assert!(eval.last_output(EmitterId(42)).is_none());

        eval.restore_pie_snapshot();
        assert_eq!(eval.state_hash(), baseline);
        assert_eq!(eval.participant_name(), "sound_attenuation_cone_eval");
    }
}
