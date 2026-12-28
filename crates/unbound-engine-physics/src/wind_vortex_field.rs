use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

pub const WIND_VORTEX_FIELD_HASH_DOMAIN: &[u8] = b"unbound.physics.wind_vortex_field.v1";

pub const MAX_FORCE_FIELDS: usize = 256;

pub const BPS_SCALE: i128 = 10_000;

pub const DEFAULT_MAX_NET_FORCE_MAGNITUDE: i64 = 1_000_000_000;

#[must_use]
pub const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1_u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Vec3Mm {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl Vec3Mm {
    pub const ZERO: Self = Self { x: 0, y: 0, z: 0 };

    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }

    #[must_use]
    pub fn magnitude_mm(self) -> u64 {
        let mag = vec3_length_u128([i128::from(self.x), i128::from(self.y), i128::from(self.z)]);
        u64::try_from(mag).unwrap_or(u64::MAX)
    }

    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self {
            x: self.x.saturating_add(rhs.x),
            y: self.y.saturating_add(rhs.y),
            z: self.z.saturating_add(rhs.z),
        }
    }

    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            x: self.x.saturating_sub(rhs.x),
            y: self.y.saturating_sub(rhs.y),
            z: self.z.saturating_sub(rhs.z),
        }
    }

    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        hasher.write_i64(self.x);
        hasher.write_i64(self.y);
        hasher.write_i64(self.z);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FalloffModel {
    Constant,
    Linear,
    InverseSquareClamped { core_radius_mm: i64 },
}

impl FalloffModel {
    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Constant => {
                hasher.write_u32(0);
            }
            Self::Linear => {
                hasher.write_u32(1);
            }
            Self::InverseSquareClamped { core_radius_mm } => {
                hasher.write_u32(2);
                hasher.write_i64(core_radius_mm);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ForceFieldKind {
    DirectionalWind {
        dir_bps: [i32; 3],
        strength: i64,
    },
    RadialPulse {
        strength: i64,
    },
    Vortex {
        axis_bps: [i32; 3],
        tangential_strength: i64,
        inward_strength: i64,
        updraft_strength: i64,
    },
}

impl ForceFieldKind {
    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::DirectionalWind { dir_bps, strength } => {
                hasher.write_u32(0);
                hasher.write_i32(dir_bps[0]);
                hasher.write_i32(dir_bps[1]);
                hasher.write_i32(dir_bps[2]);
                hasher.write_i64(strength);
            }
            Self::RadialPulse { strength } => {
                hasher.write_u32(1);
                hasher.write_i64(strength);
            }
            Self::Vortex {
                axis_bps,
                tangential_strength,
                inward_strength,
                updraft_strength,
            } => {
                hasher.write_u32(2);
                hasher.write_i32(axis_bps[0]);
                hasher.write_i32(axis_bps[1]);
                hasher.write_i32(axis_bps[2]);
                hasher.write_i64(tangential_strength);
                hasher.write_i64(inward_strength);
                hasher.write_i64(updraft_strength);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ForceFieldEmitter {
    pub field_id: u64,
    pub origin_mm: Vec3Mm,
    pub radius_mm: i64,
    pub layer_mask: u32,
    pub enabled: bool,
    pub falloff: FalloffModel,
    pub kind: ForceFieldKind,
    pub gust_phase_ms: u64,
    pub gust_period_ms: u64,
    pub gust_amplitude_bps: u16,
}

impl ForceFieldEmitter {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.field_id);
        self.origin_mm.write_to_hasher(hasher);
        hasher.write_i64(self.radius_mm);
        hasher.write_u32(self.layer_mask);
        hasher.write_bool(self.enabled);
        self.falloff.write_to_hasher(hasher);
        self.kind.write_to_hasher(hasher);
        hasher.write_u64(self.gust_phase_ms);
        hasher.write_u64(self.gust_period_ms);
        hasher.write_u32(u32::from(self.gust_amplitude_bps));
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldSampleResult {
    pub net_force: Vec3Mm,
    pub contributing_fields: u32,
    pub clamped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindVortexFieldError {
    CapacityExceeded { max_fields: usize },
    DuplicateFieldId(u64),
    UnknownFieldId(u64),
    NegativeMaxForceMagnitude(i64),
}

impl fmt::Display for WindVortexFieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded { max_fields } => {
                write!(f, "force field capacity exceeded (max {max_fields})")
            }
            Self::DuplicateFieldId(id) => write!(f, "duplicate force field id {id}"),
            Self::UnknownFieldId(id) => write!(f, "unknown force field id {id}"),
            Self::NegativeMaxForceMagnitude(value) => {
                write!(
                    f,
                    "max_net_force_magnitude must be non-negative, got {value}"
                )
            }
        }
    }
}

impl std::error::Error for WindVortexFieldError {}

#[derive(Debug, Clone)]
struct WindVortexFieldPieSnapshot {
    fields: BTreeMap<u64, ForceFieldEmitter>,
    sim_time_ms: u64,
    max_net_force_magnitude: i64,
}

#[derive(Debug, Clone)]
pub struct WindVortexField {
    fields: BTreeMap<u64, ForceFieldEmitter>,
    sim_time_ms: u64,
    max_net_force_magnitude: i64,
    initial_max_net_force_magnitude: i64,
    pie_snapshot: Option<WindVortexFieldPieSnapshot>,
}

impl Default for WindVortexField {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_NET_FORCE_MAGNITUDE)
    }
}

impl WindVortexField {
    #[must_use]
    pub fn new(max_net_force_magnitude: i64) -> Self {
        let clamped_max = max_net_force_magnitude.max(0);
        Self {
            fields: BTreeMap::new(),
            sim_time_ms: 0,
            max_net_force_magnitude: clamped_max,
            initial_max_net_force_magnitude: clamped_max,
            pie_snapshot: None,
        }
    }

    pub fn try_new(max_net_force_magnitude: i64) -> Result<Self, WindVortexFieldError> {
        if max_net_force_magnitude < 0 {
            return Err(WindVortexFieldError::NegativeMaxForceMagnitude(
                max_net_force_magnitude,
            ));
        }
        Ok(Self::new(max_net_force_magnitude))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    #[must_use]
    pub const fn sim_time_ms(&self) -> u64 {
        self.sim_time_ms
    }

    #[must_use]
    pub const fn max_net_force_magnitude(&self) -> i64 {
        self.max_net_force_magnitude
    }

    pub fn set_max_net_force_magnitude(&mut self, max_net_force_magnitude: i64) {
        self.max_net_force_magnitude = max_net_force_magnitude.max(0);
    }

    pub fn advance_time_ms(&mut self, delta_ms: u64) {
        self.sim_time_ms = self.sim_time_ms.saturating_add(delta_ms);
    }

    pub fn set_time_ms(&mut self, time_ms: u64) {
        self.sim_time_ms = time_ms;
    }

    #[must_use]
    pub fn get_field(&self, field_id: u64) -> Option<&ForceFieldEmitter> {
        self.fields.get(&field_id)
    }

    #[must_use]
    pub const fn fields(&self) -> &BTreeMap<u64, ForceFieldEmitter> {
        &self.fields
    }

    pub fn register_field(
        &mut self,
        emitter: ForceFieldEmitter,
    ) -> Result<(), WindVortexFieldError> {
        if self.fields.contains_key(&emitter.field_id) {
            return Err(WindVortexFieldError::DuplicateFieldId(emitter.field_id));
        }
        if self.fields.len() >= MAX_FORCE_FIELDS {
            return Err(WindVortexFieldError::CapacityExceeded {
                max_fields: MAX_FORCE_FIELDS,
            });
        }
        self.fields.insert(emitter.field_id, emitter);
        Ok(())
    }

    pub fn upsert_field(
        &mut self,
        emitter: ForceFieldEmitter,
    ) -> Result<Option<ForceFieldEmitter>, WindVortexFieldError> {
        if !self.fields.contains_key(&emitter.field_id) && self.fields.len() >= MAX_FORCE_FIELDS {
            return Err(WindVortexFieldError::CapacityExceeded {
                max_fields: MAX_FORCE_FIELDS,
            });
        }
        Ok(self.fields.insert(emitter.field_id, emitter))
    }

    pub fn remove_field(&mut self, field_id: u64) -> Option<ForceFieldEmitter> {
        self.fields.remove(&field_id)
    }

    pub fn set_field_enabled(
        &mut self,
        field_id: u64,
        enabled: bool,
    ) -> Result<(), WindVortexFieldError> {
        let emitter = self
            .fields
            .get_mut(&field_id)
            .ok_or(WindVortexFieldError::UnknownFieldId(field_id))?;
        emitter.enabled = enabled;
        Ok(())
    }

    #[must_use]
    pub fn sample_force(&self, sample_pos_mm: Vec3Mm, query_layer_mask: u32) -> FieldSampleResult {
        self.sample_force_at(sample_pos_mm, query_layer_mask, self.sim_time_ms)
    }

    #[must_use]
    pub fn sample_force_at(
        &self,
        sample_pos_mm: Vec3Mm,
        query_layer_mask: u32,
        time_ms: u64,
    ) -> FieldSampleResult {
        if query_layer_mask == 0 || self.fields.is_empty() {
            return FieldSampleResult::default();
        }

        let mut net_x = 0_i128;
        let mut net_y = 0_i128;
        let mut net_z = 0_i128;
        let mut contributing_fields = 0_u32;

        for emitter in self.fields.values() {
            if !emitter.enabled || (emitter.layer_mask & query_layer_mask) == 0 {
                continue;
            }
            if emitter.radius_mm <= 0 {
                continue;
            }

            let dx = i128::from(sample_pos_mm.x) - i128::from(emitter.origin_mm.x);
            let dy = i128::from(sample_pos_mm.y) - i128::from(emitter.origin_mm.y);
            let dz = i128::from(sample_pos_mm.z) - i128::from(emitter.origin_mm.z);

            let radius_u128 = emitter.radius_mm as u128;
            let adx = dx.unsigned_abs();
            let ady = dy.unsigned_abs();
            let adz = dz.unsigned_abs();
            if adx > radius_u128 || ady > radius_u128 || adz > radius_u128 {
                continue;
            }

            let dist_sq = adx * adx + ady * ady + adz * adz;
            if dist_sq > radius_u128 * radius_u128 {
                continue;
            }

            let dist = isqrt_u128(dist_sq);
            contributing_fields = contributing_fields.saturating_add(1);

            let falloff_bps = evaluate_falloff_bps(emitter.falloff, dist, radius_u128);
            if falloff_bps == 0 {
                continue;
            }

            let gust_mult_bps = evaluate_gust_multiplier_bps(
                time_ms,
                emitter.gust_phase_ms,
                emitter.gust_period_ms,
                emitter.gust_amplitude_bps,
            );
            if gust_mult_bps == 0 {
                continue;
            }

            let combined_bps = (i128::from(falloff_bps) * gust_mult_bps) / BPS_SCALE;
            if combined_bps == 0 {
                continue;
            }

            let contribution = evaluate_kind_force(emitter.kind, [dx, dy, dz], dist, combined_bps);
            net_x = net_x.saturating_add(contribution[0]);
            net_y = net_y.saturating_add(contribution[1]);
            net_z = net_z.saturating_add(contribution[2]);
        }

        clamp_net_force(
            [net_x, net_y, net_z],
            contributing_fields,
            self.max_net_force_magnitude,
        )
    }

    #[must_use]
    pub fn sample_batch(&self, queries: &[(Vec3Mm, u32)]) -> Vec<FieldSampleResult> {
        queries
            .iter()
            .map(|&(pos, mask)| self.sample_force(pos, mask))
            .collect()
    }

    pub fn reset_for_pie(&mut self) {
        self.fields.clear();
        self.sim_time_ms = 0;
        self.max_net_force_magnitude = self.initial_max_net_force_magnitude;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(WIND_VORTEX_FIELD_HASH_DOMAIN);
        hasher.write_i64(self.max_net_force_magnitude);
        hasher.write_u64(self.sim_time_ms);
        hasher.write_u64(self.fields.len() as u64);
        for emitter in self.fields.values() {
            emitter.write_to_hasher(&mut hasher);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for WindVortexField {
    fn participant_name(&self) -> &'static str {
        "physics.wind_vortex_field"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(WindVortexFieldPieSnapshot {
            fields: self.fields.clone(),
            sim_time_ms: self.sim_time_ms,
            max_net_force_magnitude: self.max_net_force_magnitude,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.fields = snapshot.fields;
            self.sim_time_ms = snapshot.sim_time_ms;
            self.max_net_force_magnitude = snapshot.max_net_force_magnitude;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
pub fn evaluate_falloff_bps(falloff: FalloffModel, dist_mm: u128, radius_mm: u128) -> u32 {
    if radius_mm == 0 || dist_mm > radius_mm {
        return 0;
    }
    match falloff {
        FalloffModel::Constant => BPS_SCALE as u32,
        FalloffModel::Linear => {
            let remaining = radius_mm.saturating_sub(dist_mm);
            ((remaining * (BPS_SCALE as u128)) / radius_mm) as u32
        }
        FalloffModel::InverseSquareClamped { core_radius_mm } => {
            let core = if core_radius_mm <= 0 {
                1_u128
            } else {
                core_radius_mm as u128
            };
            if dist_mm <= core {
                return BPS_SCALE as u32;
            }
            let ratio_bps = (core * (BPS_SCALE as u128)) / dist_mm;
            ((ratio_bps * ratio_bps) / (BPS_SCALE as u128)) as u32
        }
    }
}

#[must_use]
pub fn evaluate_gust_multiplier_bps(
    time_ms: u64,
    gust_phase_ms: u64,
    gust_period_ms: u64,
    gust_amplitude_bps: u16,
) -> i128 {
    if gust_period_ms == 0 || gust_amplitude_bps == 0 {
        return BPS_SCALE;
    }
    let period = u128::from(gust_period_ms);
    let t = u128::from(time_ms) + u128::from(gust_phase_ms);
    let pos = t % period;
    let q = pos * 4;
    let wave_bps: i128 = if q < period {
        ((q * (BPS_SCALE as u128)) / period) as i128
    } else if q < period * 3 {
        BPS_SCALE - ((((q - period) * (BPS_SCALE as u128)) / period) as i128)
    } else {
        -BPS_SCALE + ((((q - period * 3) * (BPS_SCALE as u128)) / period) as i128)
    };
    let delta_bps = (wave_bps * i128::from(gust_amplitude_bps)) / BPS_SCALE;
    (BPS_SCALE + delta_bps).max(0)
}

fn evaluate_kind_force(
    kind: ForceFieldKind,
    delta: [i128; 3],
    dist: u128,
    combined_bps: i128,
) -> [i128; 3] {
    match kind {
        ForceFieldKind::DirectionalWind { dir_bps, strength } => {
            let Some(unit_dir) = normalize_i32_vec_bps(dir_bps) else {
                return [0, 0, 0];
            };
            let eff_strength = scale_by_bps(strength, combined_bps);
            [
                (eff_strength * unit_dir[0]) / BPS_SCALE,
                (eff_strength * unit_dir[1]) / BPS_SCALE,
                (eff_strength * unit_dir[2]) / BPS_SCALE,
            ]
        }
        ForceFieldKind::RadialPulse { strength } => {
            if dist == 0 {
                return [0, 0, 0];
            }
            let dist_i128 = dist as i128;
            let unit_rad = [
                (delta[0] * BPS_SCALE) / dist_i128,
                (delta[1] * BPS_SCALE) / dist_i128,
                (delta[2] * BPS_SCALE) / dist_i128,
            ];
            let eff_strength = scale_by_bps(strength, combined_bps);
            [
                (eff_strength * unit_rad[0]) / BPS_SCALE,
                (eff_strength * unit_rad[1]) / BPS_SCALE,
                (eff_strength * unit_rad[2]) / BPS_SCALE,
            ]
        }
        ForceFieldKind::Vortex {
            axis_bps,
            tangential_strength,
            inward_strength,
            updraft_strength,
        } => {
            let Some(axis_unit) = normalize_i32_vec_bps(axis_bps) else {
                return [0, 0, 0];
            };

            let eff_updraft = scale_by_bps(updraft_strength, combined_bps);
            let mut fx = (eff_updraft * axis_unit[0]) / BPS_SCALE;
            let mut fy = (eff_updraft * axis_unit[1]) / BPS_SCALE;
            let mut fz = (eff_updraft * axis_unit[2]) / BPS_SCALE;

            let axial_proj =
                (delta[0] * axis_unit[0] + delta[1] * axis_unit[1] + delta[2] * axis_unit[2])
                    / BPS_SCALE;
            let radial = [
                delta[0] - (axial_proj * axis_unit[0]) / BPS_SCALE,
                delta[1] - (axial_proj * axis_unit[1]) / BPS_SCALE,
                delta[2] - (axial_proj * axis_unit[2]) / BPS_SCALE,
            ];

            if let Some(rad_unit) = normalize_i128_vec_bps(radial) {
                let eff_inward = scale_by_bps(inward_strength, combined_bps);
                fx = fx.saturating_sub((eff_inward * rad_unit[0]) / BPS_SCALE);
                fy = fy.saturating_sub((eff_inward * rad_unit[1]) / BPS_SCALE);
                fz = fz.saturating_sub((eff_inward * rad_unit[2]) / BPS_SCALE);

                let cross = [
                    (axis_unit[1] * rad_unit[2] - axis_unit[2] * rad_unit[1]) / BPS_SCALE,
                    (axis_unit[2] * rad_unit[0] - axis_unit[0] * rad_unit[2]) / BPS_SCALE,
                    (axis_unit[0] * rad_unit[1] - axis_unit[1] * rad_unit[0]) / BPS_SCALE,
                ];
                if let Some(tan_unit) = normalize_i128_vec_bps(cross) {
                    let eff_tan = scale_by_bps(tangential_strength, combined_bps);
                    fx = fx.saturating_add((eff_tan * tan_unit[0]) / BPS_SCALE);
                    fy = fy.saturating_add((eff_tan * tan_unit[1]) / BPS_SCALE);
                    fz = fz.saturating_add((eff_tan * tan_unit[2]) / BPS_SCALE);
                }
            }

            [fx, fy, fz]
        }
    }
}

#[inline]
const fn scale_by_bps(value: i64, bps: i128) -> i128 {
    ((value as i128) * bps) / BPS_SCALE
}

fn normalize_i32_vec_bps(v: [i32; 3]) -> Option<[i128; 3]> {
    let x = i128::from(v[0]);
    let y = i128::from(v[1]);
    let z = i128::from(v[2]);
    let sq = x.unsigned_abs() * x.unsigned_abs()
        + y.unsigned_abs() * y.unsigned_abs()
        + z.unsigned_abs() * z.unsigned_abs();
    let len = isqrt_u128(sq);
    if len == 0 {
        return None;
    }
    let len_i128 = len as i128;
    Some([
        (x * BPS_SCALE) / len_i128,
        (y * BPS_SCALE) / len_i128,
        (z * BPS_SCALE) / len_i128,
    ])
}

fn normalize_i128_vec_bps(v: [i128; 3]) -> Option<[i128; 3]> {
    let len = vec3_length_u128(v);
    if len == 0 {
        return None;
    }
    Some([
        scale_signed_ratio(v[0], BPS_SCALE as u128, len),
        scale_signed_ratio(v[1], BPS_SCALE as u128, len),
        scale_signed_ratio(v[2], BPS_SCALE as u128, len),
    ])
}

fn vec3_length_u128(v: [i128; 3]) -> u128 {
    let ax = v[0].unsigned_abs();
    let ay = v[1].unsigned_abs();
    let az = v[2].unsigned_abs();
    let max_c = ax.max(ay).max(az);
    if max_c == 0 {
        return 0;
    }
    let shift = if max_c > (1_u128 << 61) {
        (128 - max_c.leading_zeros()).saturating_sub(61)
    } else {
        0
    };
    let sx = ax >> shift;
    let sy = ay >> shift;
    let sz = az >> shift;
    isqrt_u128(sx * sx + sy * sy + sz * sz) << shift
}

fn scale_signed_ratio(component: i128, num: u128, den: u128) -> i128 {
    if component == 0 || num == 0 || den == 0 {
        return 0;
    }
    let neg = component < 0;
    let abs_c = component.unsigned_abs();
    let mag = if let Some(prod) = abs_c.checked_mul(num) {
        prod / den
    } else {
        let shift_c = (128 - abs_c.leading_zeros()).saturating_sub(64);
        let shift_n = (128 - num.leading_zeros()).saturating_sub(64);
        let total_shift = shift_c + shift_n;
        let sc = abs_c >> shift_c;
        let sn = num >> shift_n;
        let sd = (den >> total_shift).max(1);
        (sc * sn) / sd
    };
    let capped = mag.min(i128::MAX as u128) as i128;
    if neg { -capped } else { capped }
}

fn clamp_net_force(
    raw: [i128; 3],
    contributing_fields: u32,
    max_net_force_magnitude: i64,
) -> FieldSampleResult {
    let max_mag = max_net_force_magnitude.max(0) as u128;
    let net_mag = vec3_length_u128(raw);

    if net_mag > max_mag {
        if max_mag == 0 {
            return FieldSampleResult {
                net_force: Vec3Mm::ZERO,
                contributing_fields,
                clamped: true,
            };
        }
        let cx = clamp_i128_to_i64(scale_signed_ratio(raw[0], max_mag, net_mag));
        let cy = clamp_i128_to_i64(scale_signed_ratio(raw[1], max_mag, net_mag));
        let cz = clamp_i128_to_i64(scale_signed_ratio(raw[2], max_mag, net_mag));
        return FieldSampleResult {
            net_force: Vec3Mm::new(cx, cy, cz),
            contributing_fields,
            clamped: true,
        };
    }

    let overflow_i64 = raw
        .iter()
        .any(|&c| c > i128::from(i64::MAX) || c < i128::from(i64::MIN));
    FieldSampleResult {
        net_force: Vec3Mm::new(
            clamp_i128_to_i64(raw[0]),
            clamp_i128_to_i64(raw[1]),
            clamp_i128_to_i64(raw[2]),
        ),
        contributing_fields,
        clamped: overflow_i64,
    }
}

#[inline]
const fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > i64::MAX as i128 {
        i64::MAX
    } else if value < i64::MIN as i128 {
        i64::MIN
    } else {
        value as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isqrt_u128_exact_for_boundaries_and_squares() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(2), 1);
        assert_eq!(isqrt_u128(3), 1);
        assert_eq!(isqrt_u128(4), 2);
        assert_eq!(isqrt_u128(999_999), 999);
        assert_eq!(isqrt_u128(1_000_000), 1_000);
        let root_max = isqrt_u128(u128::MAX);
        assert_eq!(root_max, u128::from(u64::MAX));
        assert!(root_max.checked_mul(root_max).is_some());
    }

    #[test]
    fn gust_triangle_wave_is_periodic_and_clamped_non_negative() {
        assert_eq!(evaluate_gust_multiplier_bps(0, 0, 1000, 2500), 10_000);
        assert_eq!(evaluate_gust_multiplier_bps(250, 0, 1000, 2500), 12_500);
        assert_eq!(evaluate_gust_multiplier_bps(500, 0, 1000, 2500), 10_000);
        assert_eq!(evaluate_gust_multiplier_bps(750, 0, 1000, 2500), 7_500);
        assert_eq!(evaluate_gust_multiplier_bps(1000, 0, 1000, 2500), 10_000);
        assert_eq!(evaluate_gust_multiplier_bps(750, 0, 1000, 20_000), 0);
        assert_eq!(
            evaluate_gust_multiplier_bps(u64::MAX, u64::MAX, 0, 5000),
            10_000
        );
    }

    #[test]
    fn falloff_models_are_monotonic_and_zero_panic() {
        assert_eq!(
            evaluate_falloff_bps(FalloffModel::Constant, 500, 1000),
            10_000
        );
        assert_eq!(evaluate_falloff_bps(FalloffModel::Linear, 0, 1000), 10_000);
        assert_eq!(evaluate_falloff_bps(FalloffModel::Linear, 500, 1000), 5_000);
        assert_eq!(evaluate_falloff_bps(FalloffModel::Linear, 1000, 1000), 0);
        assert_eq!(
            evaluate_falloff_bps(
                FalloffModel::InverseSquareClamped {
                    core_radius_mm: 200
                },
                100,
                1000
            ),
            10_000
        );
        assert_eq!(
            evaluate_falloff_bps(
                FalloffModel::InverseSquareClamped {
                    core_radius_mm: 200
                },
                400,
                1000
            ),
            2_500
        );
        assert_eq!(
            evaluate_falloff_bps(
                FalloffModel::InverseSquareClamped { core_radius_mm: 0 },
                0,
                1000
            ),
            10_000
        );
        assert_eq!(
            evaluate_falloff_bps(
                FalloffModel::InverseSquareClamped {
                    core_radius_mm: -50
                },
                10,
                1000
            ),
            100
        );
    }
}
