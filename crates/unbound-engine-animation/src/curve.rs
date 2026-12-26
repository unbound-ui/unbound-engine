use std::fmt::Debug;

use glam::{Vec2, Vec3, Vec4};
use unbound_engine_core::Blake3Hasher;

#[inline]
fn sanitize_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CurveInterpolation {
    Step,
    #[default]
    Linear,
    CubicHermite,
}

impl CurveInterpolation {
    #[inline]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Step => 0,
            Self::Linear => 1,
            Self::CubicHermite => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CurveExtrapolation {
    #[default]
    Clamp,
    Loop,
    PingPong,
}

impl CurveExtrapolation {
    #[inline]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Clamp => 0,
            Self::Loop => 1,
            Self::PingPong => 2,
        }
    }
}

pub trait CurveValue: Copy + PartialEq + Debug {
    #[must_use]
    fn zero() -> Self;

    #[must_use]
    fn sanitize(self) -> Self;

    #[must_use]
    fn lerp_value(self, other: Self, t: f32) -> Self;

    #[must_use]
    fn hermite(self, out_tangent: Self, end: Self, in_tangent: Self, dt: f32, s: f32) -> Self;

    fn hash_into(self, hasher: &mut Blake3Hasher);
}

#[inline]
fn hermite_basis(s: f32) -> (f32, f32, f32, f32) {
    let s2 = s * s;
    let s3 = s2 * s;
    let h00 = 2.0 * s3 - 3.0 * s2 + 1.0;
    let h10 = s3 - 2.0 * s2 + s;
    let h01 = -2.0 * s3 + 3.0 * s2;
    let h11 = s3 - s2;
    (h00, h10, h01, h11)
}

impl CurveValue for f32 {
    #[inline]
    fn zero() -> Self {
        0.0
    }

    #[inline]
    fn sanitize(self) -> Self {
        sanitize_f32(self)
    }

    #[inline]
    fn lerp_value(self, other: Self, t: f32) -> Self {
        sanitize_f32(self + (other - self) * t)
    }

    #[inline]
    fn hermite(self, out_tangent: Self, end: Self, in_tangent: Self, dt: f32, s: f32) -> Self {
        let (h00, h10, h01, h11) = hermite_basis(s);
        let value = h00 * self + h10 * (dt * out_tangent) + h01 * end + h11 * (dt * in_tangent);
        sanitize_f32(value)
    }

    #[inline]
    fn hash_into(self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(sanitize_f32(self));
    }
}

impl CurveValue for Vec2 {
    #[inline]
    fn zero() -> Self {
        Self::ZERO
    }

    #[inline]
    fn sanitize(self) -> Self {
        Self::new(sanitize_f32(self.x), sanitize_f32(self.y))
    }

    #[inline]
    fn lerp_value(self, other: Self, t: f32) -> Self {
        self.lerp(other, t).sanitize()
    }

    #[inline]
    fn hermite(self, out_tangent: Self, end: Self, in_tangent: Self, dt: f32, s: f32) -> Self {
        let (h00, h10, h01, h11) = hermite_basis(s);
        let value = self * h00 + out_tangent * (h10 * dt) + end * h01 + in_tangent * (h11 * dt);
        value.sanitize()
    }

    #[inline]
    fn hash_into(self, hasher: &mut Blake3Hasher) {
        hasher.write_vec2(self.sanitize());
    }
}

impl CurveValue for Vec3 {
    #[inline]
    fn zero() -> Self {
        Self::ZERO
    }

    #[inline]
    fn sanitize(self) -> Self {
        Self::new(
            sanitize_f32(self.x),
            sanitize_f32(self.y),
            sanitize_f32(self.z),
        )
    }

    #[inline]
    fn lerp_value(self, other: Self, t: f32) -> Self {
        self.lerp(other, t).sanitize()
    }

    #[inline]
    fn hermite(self, out_tangent: Self, end: Self, in_tangent: Self, dt: f32, s: f32) -> Self {
        let (h00, h10, h01, h11) = hermite_basis(s);
        let value = self * h00 + out_tangent * (h10 * dt) + end * h01 + in_tangent * (h11 * dt);
        value.sanitize()
    }

    #[inline]
    fn hash_into(self, hasher: &mut Blake3Hasher) {
        hasher.write_vec3(self.sanitize());
    }
}

impl CurveValue for Vec4 {
    #[inline]
    fn zero() -> Self {
        Self::ZERO
    }

    #[inline]
    fn sanitize(self) -> Self {
        Self::new(
            sanitize_f32(self.x),
            sanitize_f32(self.y),
            sanitize_f32(self.z),
            sanitize_f32(self.w),
        )
    }

    #[inline]
    fn lerp_value(self, other: Self, t: f32) -> Self {
        self.lerp(other, t).sanitize()
    }

    #[inline]
    fn hermite(self, out_tangent: Self, end: Self, in_tangent: Self, dt: f32, s: f32) -> Self {
        let (h00, h10, h01, h11) = hermite_basis(s);
        let value = self * h00 + out_tangent * (h10 * dt) + end * h01 + in_tangent * (h11 * dt);
        value.sanitize()
    }

    #[inline]
    fn hash_into(self, hasher: &mut Blake3Hasher) {
        let clean = self.sanitize();
        hasher.write_f32(clean.x);
        hasher.write_f32(clean.y);
        hasher.write_f32(clean.z);
        hasher.write_f32(clean.w);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Keyframe<T: CurveValue> {
    pub time: f32,
    pub value: T,
    pub in_tangent: T,
    pub out_tangent: T,
    pub interpolation: CurveInterpolation,
}

impl<T: CurveValue> Keyframe<T> {
    #[must_use]
    pub fn new(time: f32, value: T) -> Self {
        Self {
            time: sanitize_f32(time),
            value: value.sanitize(),
            in_tangent: T::zero(),
            out_tangent: T::zero(),
            interpolation: CurveInterpolation::Linear,
        }
    }

    #[must_use]
    pub fn step(time: f32, value: T) -> Self {
        Self::new(time, value).with_interpolation(CurveInterpolation::Step)
    }

    #[must_use]
    pub fn linear(time: f32, value: T) -> Self {
        Self::new(time, value).with_interpolation(CurveInterpolation::Linear)
    }

    #[must_use]
    pub fn cubic_hermite(time: f32, value: T, in_tangent: T, out_tangent: T) -> Self {
        Self {
            time: sanitize_f32(time),
            value: value.sanitize(),
            in_tangent: in_tangent.sanitize(),
            out_tangent: out_tangent.sanitize(),
            interpolation: CurveInterpolation::CubicHermite,
        }
    }

    #[must_use]
    pub const fn with_interpolation(mut self, interpolation: CurveInterpolation) -> Self {
        self.interpolation = interpolation;
        self
    }

    #[must_use]
    pub fn with_tangents(mut self, in_tangent: T, out_tangent: T) -> Self {
        self.in_tangent = in_tangent.sanitize();
        self.out_tangent = out_tangent.sanitize();
        self
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            time: sanitize_f32(self.time),
            value: self.value.sanitize(),
            in_tangent: self.in_tangent.sanitize(),
            out_tangent: self.out_tangent.sanitize(),
            interpolation: self.interpolation,
        }
    }

    fn hash_into(self, hasher: &mut Blake3Hasher) {
        let clean = self.sanitized();
        hasher.write_f32(clean.time);
        clean.value.hash_into(hasher);
        clean.in_tangent.hash_into(hasher);
        clean.out_tangent.hash_into(hasher);
        hasher.write_u32(clean.interpolation.hash_tag());
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationCurve<T: CurveValue> {
    keyframes: Vec<Keyframe<T>>,
    pre_extrapolation: CurveExtrapolation,
    post_extrapolation: CurveExtrapolation,
}

impl<T: CurveValue> Default for AnimationCurve<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: CurveValue> AnimationCurve<T> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            keyframes: Vec::new(),
            pre_extrapolation: CurveExtrapolation::Clamp,
            post_extrapolation: CurveExtrapolation::Clamp,
        }
    }

    #[must_use]
    pub fn from_keyframes<I>(iter: I) -> Self
    where
        I: IntoIterator<Item = Keyframe<T>>,
    {
        let mut curve = Self::new();
        curve.extend_keyframes(iter);
        curve
    }

    #[must_use]
    pub const fn with_pre_extrapolation(mut self, mode: CurveExtrapolation) -> Self {
        self.pre_extrapolation = mode;
        self
    }

    #[must_use]
    pub const fn with_post_extrapolation(mut self, mode: CurveExtrapolation) -> Self {
        self.post_extrapolation = mode;
        self
    }

    #[must_use]
    pub const fn with_extrapolation(
        mut self,
        pre: CurveExtrapolation,
        post: CurveExtrapolation,
    ) -> Self {
        self.pre_extrapolation = pre;
        self.post_extrapolation = post;
        self
    }

    #[must_use]
    pub const fn pre_extrapolation(&self) -> CurveExtrapolation {
        self.pre_extrapolation
    }

    #[must_use]
    pub const fn post_extrapolation(&self) -> CurveExtrapolation {
        self.post_extrapolation
    }

    #[must_use]
    pub fn keyframes(&self) -> &[Keyframe<T>] {
        &self.keyframes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.keyframes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keyframes.is_empty()
    }

    #[must_use]
    pub fn time_range(&self) -> Option<(f32, f32)> {
        let first = self.keyframes.first()?.time;
        let last = self.keyframes.last()?.time;
        Some((first, last))
    }

    #[must_use]
    pub fn duration(&self) -> f32 {
        match self.time_range() {
            Some((first, last)) => sanitize_f32((last - first).max(0.0)),
            None => 0.0,
        }
    }

    pub fn insert_keyframe(&mut self, keyframe: Keyframe<T>) -> &mut Self {
        let clean = keyframe.sanitized();
        match self
            .keyframes
            .binary_search_by(|existing| existing.time.total_cmp(&clean.time))
        {
            Ok(idx) => {
                self.keyframes[idx] = clean;
            }
            Err(idx) => {
                self.keyframes.insert(idx, clean);
            }
        }
        self
    }

    pub fn extend_keyframes<I>(&mut self, iter: I) -> &mut Self
    where
        I: IntoIterator<Item = Keyframe<T>>,
    {
        for keyframe in iter {
            self.insert_keyframe(keyframe);
        }
        self
    }

    #[must_use]
    pub fn sample(&self, time: f32) -> T {
        let len = self.keyframes.len();
        if len == 0 {
            return T::zero();
        }
        if len == 1 {
            return self.keyframes[0].value.sanitize();
        }

        let clean_time = sanitize_f32(time);
        let first_time = self.keyframes[0].time;
        let last_idx = len - 1;
        let last_time = self.keyframes[last_idx].time;
        let span = f64::from(last_time) - f64::from(first_time);

        if span <= 0.0 || !span.is_finite() {
            return self.keyframes[0].value.sanitize();
        }

        let mapped_time = if clean_time < first_time {
            match self.pre_extrapolation {
                CurveExtrapolation::Clamp => return self.keyframes[0].value.sanitize(),
                CurveExtrapolation::Loop => wrap_loop_time(clean_time, first_time, last_time, span),
                CurveExtrapolation::PingPong => {
                    wrap_ping_pong_time(clean_time, first_time, last_time, span)
                }
            }
        } else if clean_time > last_time {
            match self.post_extrapolation {
                CurveExtrapolation::Clamp => return self.keyframes[last_idx].value.sanitize(),
                CurveExtrapolation::Loop => wrap_loop_time(clean_time, first_time, last_time, span),
                CurveExtrapolation::PingPong => {
                    wrap_ping_pong_time(clean_time, first_time, last_time, span)
                }
            }
        } else {
            clean_time
        };

        if mapped_time <= first_time {
            return self.keyframes[0].value.sanitize();
        }
        if mapped_time >= last_time {
            return self.keyframes[last_idx].value.sanitize();
        }

        let idx = self
            .keyframes
            .partition_point(|kf| kf.time <= mapped_time)
            .saturating_sub(1)
            .min(last_idx - 1);
        let k0 = self.keyframes[idx];
        let k1 = self.keyframes[idx + 1];
        let dt = k1.time - k0.time;
        if !dt.is_finite() || dt <= 0.0 {
            return k0.value.sanitize();
        }
        let s = ((mapped_time - k0.time) / dt).clamp(0.0, 1.0);

        match k0.interpolation {
            CurveInterpolation::Step => k0.value.sanitize(),
            CurveInterpolation::Linear => k0.value.lerp_value(k1.value, s),
            CurveInterpolation::CubicHermite => {
                k0.value
                    .hermite(k0.out_tangent, k1.value, k1.in_tangent, dt, s)
            }
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.pre_extrapolation.hash_tag());
        hasher.write_u32(self.post_extrapolation.hash_tag());
        hasher.write_u64(self.keyframes.len() as u64);
        for &kf in &self.keyframes {
            kf.hash_into(&mut hasher);
        }
        hasher.finalize()
    }
}

pub type ScalarCurve = AnimationCurve<f32>;
pub type Vec2Curve = AnimationCurve<Vec2>;
pub type Vec3Curve = AnimationCurve<Vec3>;
pub type Vec4Curve = AnimationCurve<Vec4>;

#[inline]
fn wrap_loop_time(time: f32, first_time: f32, last_time: f32, span: f64) -> f32 {
    let offset = (f64::from(time) - f64::from(first_time)).rem_euclid(span);
    sanitize_f32((f64::from(first_time) + offset) as f32).clamp(first_time, last_time)
}

#[inline]
fn wrap_ping_pong_time(time: f32, first_time: f32, last_time: f32, span: f64) -> f32 {
    let period = 2.0 * span;
    let phase = (f64::from(time) - f64::from(first_time)).rem_euclid(period);
    let offset = if phase <= span { phase } else { period - phase };
    sanitize_f32((f64::from(first_time) + offset) as f32).clamp(first_time, last_time)
}

#[cfg(test)]
mod tests {
    use glam::Vec3;

    use super::{AnimationCurve, CurveExtrapolation, CurveInterpolation, Keyframe};

    #[test]
    fn empty_and_non_finite_curve_never_panics() {
        let empty = AnimationCurve::<f32>::new();
        assert_eq!(empty.sample(0.5), 0.0);
        assert_eq!(empty.sample(f32::NAN), 0.0);

        let curve = AnimationCurve::from_keyframes([
            Keyframe::cubic_hermite(f32::NAN, f32::INFINITY, f32::NEG_INFINITY, f32::NAN),
            Keyframe::cubic_hermite(1.0, 2.0, f32::INFINITY, f32::NEG_INFINITY),
        ])
        .with_extrapolation(CurveExtrapolation::PingPong, CurveExtrapolation::Loop);

        for &t in &[f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.0, 0.5, 2.5] {
            assert!(curve.sample(t).is_finite());
        }
    }

    #[test]
    fn duplicate_timestamp_overwrites_stably_and_vec3_samples_cleanly() {
        let curve = AnimationCurve::from_keyframes([
            Keyframe::linear(1.0, Vec3::new(10.0, 0.0, 0.0)),
            Keyframe::linear(0.0, Vec3::ZERO),
            Keyframe::new(1.0, Vec3::new(2.0, 4.0, 6.0))
                .with_interpolation(CurveInterpolation::Linear),
        ]);
        assert_eq!(curve.len(), 2);
        let mid = curve.sample(0.5);
        assert!((mid - Vec3::new(1.0, 2.0, 3.0)).length() < 1e-5);
    }
}
