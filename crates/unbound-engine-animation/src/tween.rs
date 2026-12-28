use std::f32::consts::{FRAC_PI_2, PI};

use glam::{Quat, Vec3, Vec4};
use unbound_engine_core::{Blake3Hasher, Transform};

use crate::error::AnimationError;
use crate::skeleton::slerp_shortest_arc;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ease {
    #[default]
    Linear,
    QuadIn,
    QuadOut,
    QuadInOut,
    CubicIn,
    CubicOut,
    CubicInOut,
    SineIn,
    SineOut,
    SineInOut,
    ExpoIn,
    ExpoOut,
    BackOut,
}

impl Ease {
    #[must_use]
    pub fn sample(self, t: f32) -> f32 {
        let x = t.clamp(0.0, 1.0);
        match self {
            Self::Linear => x,
            Self::QuadIn => x * x,
            Self::QuadOut => 1.0 - (1.0 - x) * (1.0 - x),
            Self::QuadInOut => {
                if x < 0.5 {
                    2.0 * x * x
                } else {
                    1.0 - (-2.0 * x + 2.0).powi(2) * 0.5
                }
            }
            Self::CubicIn => x * x * x,
            Self::CubicOut => 1.0 - (1.0 - x).powi(3),
            Self::CubicInOut => {
                if x < 0.5 {
                    4.0 * x * x * x
                } else {
                    1.0 - (-2.0 * x + 2.0).powi(3) * 0.5
                }
            }
            Self::SineIn => 1.0 - (x * FRAC_PI_2).cos(),
            Self::SineOut => (x * FRAC_PI_2).sin(),
            Self::SineInOut => -((PI * x).cos() - 1.0) * 0.5,
            Self::ExpoIn => {
                if x <= 0.0 {
                    0.0
                } else {
                    2.0_f32.powf(10.0 * x - 10.0)
                }
            }
            Self::ExpoOut => {
                if x >= 1.0 {
                    1.0
                } else {
                    1.0 - 2.0_f32.powf(-10.0 * x)
                }
            }
            Self::BackOut => {
                let c1 = 1.70158_f32;
                let c3 = c1 + 1.0;
                1.0 + c3 * (x - 1.0).powi(3) + c1 * (x - 1.0).powi(2)
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TweenLoopMode {
    #[default]
    Once,
    Loop {
        max_loops: Option<u32>,
    },
    PingPong {
        max_half_cycles: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TweenTarget {
    Translation,
    Rotation,
    Scale,
    UniformScale,
    MaterialOpacity,
    MaterialEmissiveIntensity,
    MaterialBaseColor,
    MaterialRoughness,
    MaterialMetallic,
    LayerWeight(usize),
}

impl TweenTarget {
    #[must_use]
    pub const fn expected_value_kind(self) -> &'static str {
        match self {
            Self::Translation | Self::Scale => "Vec3",
            Self::Rotation => "Quat",
            Self::MaterialBaseColor => "Vec4",
            Self::UniformScale
            | Self::MaterialOpacity
            | Self::MaterialEmissiveIntensity
            | Self::MaterialRoughness
            | Self::MaterialMetallic
            | Self::LayerWeight(_) => "Scalar",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TweenValue {
    Scalar(f32),
    Vec3(Vec3),
    Vec4(Vec4),
    Quat(Quat),
}

impl TweenValue {
    #[must_use]
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::Scalar(_) => "Scalar",
            Self::Vec3(_) => "Vec3",
            Self::Vec4(_) => "Vec4",
            Self::Quat(_) => "Quat",
        }
    }

    #[must_use]
    pub fn lerp(self, other: Self, t: f32) -> Self {
        match (self, other) {
            (Self::Scalar(a), Self::Scalar(b)) => Self::Scalar(a + (b - a) * t),
            (Self::Vec3(a), Self::Vec3(b)) => Self::Vec3(a + (b - a) * t),
            (Self::Vec4(a), Self::Vec4(b)) => Self::Vec4(a + (b - a) * t),
            (Self::Quat(a), Self::Quat(b)) => Self::Quat(slerp_shortest_arc(a, b, t)),
            _ => self,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MaterialTweenParams {
    pub opacity: f32,
    pub emissive_intensity: f32,
    pub base_color: Vec4,
    pub roughness: f32,
    pub metallic: f32,
}

impl Default for MaterialTweenParams {
    fn default() -> Self {
        Self {
            opacity: 1.0,
            emissive_intensity: 0.0,
            base_color: Vec4::ONE,
            roughness: 0.5,
            metallic: 0.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Tween {
    target: TweenTarget,
    from: TweenValue,
    to: TweenValue,
    duration: f32,
    ease: Ease,
    loop_mode: TweenLoopMode,
    elapsed: f32,
    finished: bool,
}

impl Tween {
    pub fn new(
        target: TweenTarget,
        from: TweenValue,
        to: TweenValue,
        duration: f32,
        ease: Ease,
        loop_mode: TweenLoopMode,
    ) -> Result<Self, AnimationError> {
        if !duration.is_finite() || duration <= 0.0 {
            return Err(AnimationError::InvalidTweenDuration(duration));
        }
        let expected = target.expected_value_kind();
        if from.kind_name() != expected {
            return Err(AnimationError::TweenValueTypeMismatch {
                expected,
                actual: from.kind_name(),
            });
        }
        if to.kind_name() != expected {
            return Err(AnimationError::TweenValueTypeMismatch {
                expected,
                actual: to.kind_name(),
            });
        }
        Ok(Self {
            target,
            from,
            to,
            duration,
            ease,
            loop_mode,
            elapsed: 0.0,
            finished: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_snapshot_parts(
        target: TweenTarget,
        from: TweenValue,
        to: TweenValue,
        duration: f32,
        ease: Ease,
        loop_mode: TweenLoopMode,
        elapsed: f32,
        finished: bool,
    ) -> Result<Self, AnimationError> {
        let mut tween = Self::new(target, from, to, duration, ease, loop_mode)?;
        tween.elapsed = if elapsed.is_finite() && elapsed > 0.0 {
            elapsed
        } else {
            0.0
        };
        tween.finished = finished;
        Ok(tween)
    }

    #[must_use]
    pub const fn target(&self) -> TweenTarget {
        self.target
    }

    #[must_use]
    #[allow(clippy::wrong_self_convention)]
    pub(crate) const fn from_value(&self) -> TweenValue {
        self.from
    }

    #[must_use]
    pub(crate) const fn to_value(&self) -> TweenValue {
        self.to
    }

    #[must_use]
    pub(crate) const fn duration(&self) -> f32 {
        self.duration
    }

    #[must_use]
    pub(crate) const fn ease(&self) -> Ease {
        self.ease
    }

    #[must_use]
    pub(crate) const fn loop_mode(&self) -> TweenLoopMode {
        self.loop_mode
    }

    #[must_use]
    pub(crate) const fn elapsed(&self) -> f32 {
        self.elapsed
    }

    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    #[must_use]
    pub fn progress(&self) -> f32 {
        let cycles = self.elapsed / self.duration;
        match self.loop_mode {
            TweenLoopMode::Once => cycles.clamp(0.0, 1.0),
            TweenLoopMode::Loop { max_loops } => {
                if let Some(limit) = max_loops
                    && self.elapsed >= self.duration * (limit as f32)
                {
                    return 1.0;
                }
                cycles.fract()
            }
            TweenLoopMode::PingPong { max_half_cycles } => {
                if let Some(limit) = max_half_cycles
                    && self.elapsed >= self.duration * (limit as f32)
                {
                    return if limit.is_multiple_of(2) { 0.0 } else { 1.0 };
                }
                let half_index = cycles.floor() as u64;
                let frac = cycles.fract();
                if half_index.is_multiple_of(2) {
                    frac
                } else {
                    1.0 - frac
                }
            }
        }
    }

    #[must_use]
    pub fn current_value(&self) -> TweenValue {
        let eased = self.ease.sample(self.progress());
        self.from.lerp(self.to, eased)
    }

    pub fn advance(&mut self, dt: f32) -> TweenValue {
        if !self.finished && dt.is_finite() && dt > 0.0 {
            self.elapsed += dt;
            match self.loop_mode {
                TweenLoopMode::Once => {
                    if self.elapsed >= self.duration {
                        self.elapsed = self.duration;
                        self.finished = true;
                    }
                }
                TweenLoopMode::Loop { max_loops } => {
                    if let Some(limit) = max_loops {
                        let max_time = self.duration * (limit as f32);
                        if self.elapsed >= max_time {
                            self.elapsed = max_time;
                            self.finished = true;
                        }
                    }
                }
                TweenLoopMode::PingPong { max_half_cycles } => {
                    if let Some(limit) = max_half_cycles {
                        let max_time = self.duration * (limit as f32);
                        if self.elapsed >= max_time {
                            self.elapsed = max_time;
                            self.finished = true;
                        }
                    }
                }
            }
        }
        self.current_value()
    }

    pub fn reset(&mut self) {
        self.elapsed = 0.0;
        self.finished = false;
    }

    fn hash_value(value: TweenValue, hasher: &mut Blake3Hasher) {
        match value {
            TweenValue::Scalar(v) => {
                hasher.write_u32(0);
                hasher.write_f32(v);
            }
            TweenValue::Vec3(v) => {
                hasher.write_u32(1);
                for c in v.to_array() {
                    hasher.write_f32(c);
                }
            }
            TweenValue::Vec4(v) => {
                hasher.write_u32(2);
                for c in v.to_array() {
                    hasher.write_f32(c);
                }
            }
            TweenValue::Quat(q) => {
                hasher.write_u32(3);
                for c in q.to_array() {
                    hasher.write_f32(c);
                }
            }
        }
    }

    pub(crate) fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self.target {
            TweenTarget::Translation => hasher.write_u32(0),
            TweenTarget::Rotation => hasher.write_u32(1),
            TweenTarget::Scale => hasher.write_u32(2),
            TweenTarget::UniformScale => hasher.write_u32(3),
            TweenTarget::MaterialOpacity => hasher.write_u32(4),
            TweenTarget::MaterialEmissiveIntensity => hasher.write_u32(5),
            TweenTarget::MaterialBaseColor => hasher.write_u32(6),
            TweenTarget::MaterialRoughness => hasher.write_u32(7),
            TweenTarget::MaterialMetallic => hasher.write_u32(8),
            TweenTarget::LayerWeight(idx) => {
                hasher.write_u32(9);
                hasher.write_u64(idx as u64);
            }
        }
        Self::hash_value(self.from, hasher);
        Self::hash_value(self.to, hasher);
        hasher.write_f32(self.duration);
        hasher.write_u32(match self.ease {
            Ease::Linear => 0,
            Ease::QuadIn => 1,
            Ease::QuadOut => 2,
            Ease::QuadInOut => 3,
            Ease::CubicIn => 4,
            Ease::CubicOut => 5,
            Ease::CubicInOut => 6,
            Ease::SineIn => 7,
            Ease::SineOut => 8,
            Ease::SineInOut => 9,
            Ease::ExpoIn => 10,
            Ease::ExpoOut => 11,
            Ease::BackOut => 12,
        });
        match self.loop_mode {
            TweenLoopMode::Once => hasher.write_u32(0),
            TweenLoopMode::Loop { max_loops } => {
                hasher.write_u32(1);
                hasher.write_bool(max_loops.is_some());
                if let Some(limit) = max_loops {
                    hasher.write_u32(limit);
                }
            }
            TweenLoopMode::PingPong { max_half_cycles } => {
                hasher.write_u32(2);
                hasher.write_bool(max_half_cycles.is_some());
                if let Some(limit) = max_half_cycles {
                    hasher.write_u32(limit);
                }
            }
        }
        hasher.write_f32(self.elapsed);
        hasher.write_bool(self.finished);
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct TweenPlayer {
    tweens: Vec<Tween>,
}

impl TweenPlayer {
    #[must_use]
    pub const fn new() -> Self {
        Self { tweens: Vec::new() }
    }

    pub fn add(&mut self, tween: Tween) {
        self.tweens.push(tween);
    }

    #[must_use]
    pub fn tweens(&self) -> &[Tween] {
        &self.tweens
    }

    pub(crate) fn restore_tweens(&mut self, tweens: Vec<Tween>) {
        self.tweens = tweens;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.tweens.len() as u64);
        for tween in &self.tweens {
            tween.hash_into(&mut hasher);
        }
        hasher.finalize()
    }

    pub fn advance_all(&mut self, dt: f32) {
        for tween in &mut self.tweens {
            tween.advance(dt);
        }
    }

    pub fn apply_to_transform(&self, transform: &mut Transform) -> bool {
        let mut changed = false;
        for tween in &self.tweens {
            match (tween.target(), tween.current_value()) {
                (TweenTarget::Translation, TweenValue::Vec3(v)) => {
                    transform.translation = v;
                    changed = true;
                }
                (TweenTarget::Rotation, TweenValue::Quat(q)) => {
                    transform.rotation = q;
                    changed = true;
                }
                (TweenTarget::Scale, TweenValue::Vec3(v)) => {
                    transform.scale = v;
                    changed = true;
                }
                (TweenTarget::UniformScale, TweenValue::Scalar(s)) => {
                    transform.scale = Vec3::splat(s);
                    changed = true;
                }
                _ => {}
            }
        }
        changed
    }

    pub fn apply_to_material(&self, material: &mut MaterialTweenParams) -> bool {
        let mut changed = false;
        for tween in &self.tweens {
            match (tween.target(), tween.current_value()) {
                (TweenTarget::MaterialOpacity, TweenValue::Scalar(v)) => {
                    material.opacity = v;
                    changed = true;
                }
                (TweenTarget::MaterialEmissiveIntensity, TweenValue::Scalar(v)) => {
                    material.emissive_intensity = v;
                    changed = true;
                }
                (TweenTarget::MaterialBaseColor, TweenValue::Vec4(v)) => {
                    material.base_color = v;
                    changed = true;
                }
                (TweenTarget::MaterialRoughness, TweenValue::Scalar(v)) => {
                    material.roughness = v;
                    changed = true;
                }
                (TweenTarget::MaterialMetallic, TweenValue::Scalar(v)) => {
                    material.metallic = v;
                    changed = true;
                }
                _ => {}
            }
        }
        changed
    }

    pub fn reset_all(&mut self) {
        for tween in &mut self.tweens {
            tween.reset();
        }
    }

    pub fn clear(&mut self) {
        self.tweens.clear();
    }

    pub fn prune_finished(&mut self) {
        self.tweens.retain(|t| !t.is_finished());
    }
}

#[cfg(test)]
mod tests {
    use glam::{Quat, Vec3, Vec4};
    use unbound_engine_core::Transform;

    use crate::error::AnimationError;

    use super::{
        Ease, MaterialTweenParams, Tween, TweenLoopMode, TweenPlayer, TweenTarget, TweenValue,
    };

    #[test]
    fn tween_rejects_mismatched_value_type_and_non_positive_duration() {
        let bad_type = Tween::new(
            TweenTarget::Translation,
            TweenValue::Scalar(0.0),
            TweenValue::Scalar(1.0),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        );
        assert!(matches!(
            bad_type,
            Err(AnimationError::TweenValueTypeMismatch {
                expected: "Vec3",
                actual: "Scalar"
            })
        ));

        let bad_dur = Tween::new(
            TweenTarget::MaterialOpacity,
            TweenValue::Scalar(0.0),
            TweenValue::Scalar(1.0),
            0.0,
            Ease::Linear,
            TweenLoopMode::Once,
        );
        assert!(matches!(
            bad_dur,
            Err(AnimationError::InvalidTweenDuration(_))
        ));
    }

    #[test]
    fn tween_fixed_step_deterministic_with_ping_pong_and_easing() {
        let mut tween = match Tween::new(
            TweenTarget::MaterialOpacity,
            TweenValue::Scalar(0.0),
            TweenValue::Scalar(1.0),
            1.0,
            Ease::QuadIn,
            TweenLoopMode::PingPong {
                max_half_cycles: Some(2),
            },
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid tween: {err}"),
        };

        let v_half = tween.advance(0.5);
        assert_eq!(v_half, TweenValue::Scalar(0.25));
        assert!(!tween.is_finished());

        let v_back = tween.advance(1.0);
        assert_eq!(v_back, TweenValue::Scalar(0.25));
        assert!(!tween.is_finished());

        let v_end = tween.advance(0.5);
        assert_eq!(v_end, TweenValue::Scalar(0.0));
        assert!(tween.is_finished());
    }

    #[test]
    fn tween_player_drives_transform_and_material_deterministically() {
        let mut player = TweenPlayer::new();
        let t_pos = match Tween::new(
            TweenTarget::Translation,
            TweenValue::Vec3(Vec3::ZERO),
            TweenValue::Vec3(Vec3::new(0.0, 10.0, 0.0)),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid translation tween: {err}"),
        };
        let t_rot = match Tween::new(
            TweenTarget::Rotation,
            TweenValue::Quat(Quat::from_rotation_y(0.0)),
            TweenValue::Quat(-Quat::from_rotation_y(1.0)),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid rotation tween: {err}"),
        };
        let t_color = match Tween::new(
            TweenTarget::MaterialBaseColor,
            TweenValue::Vec4(Vec4::new(0.0, 0.0, 0.0, 1.0)),
            TweenValue::Vec4(Vec4::new(1.0, 0.5, 0.25, 1.0)),
            1.0,
            Ease::Linear,
            TweenLoopMode::Once,
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected valid color tween: {err}"),
        };

        player.add(t_pos);
        player.add(t_rot);
        player.add(t_color);
        player.advance_all(0.5);

        let mut transform = Transform::IDENTITY;
        let mut material = MaterialTweenParams::default();
        assert!(player.apply_to_transform(&mut transform));
        assert!(player.apply_to_material(&mut material));

        assert!((transform.translation - Vec3::new(0.0, 5.0, 0.0)).length() < 1e-5);
        let expected_q = Quat::from_rotation_y(0.5);
        assert!((transform.rotation.dot(expected_q).abs() - 1.0).abs() < 1e-5);
        assert!((material.base_color - Vec4::new(0.5, 0.25, 0.125, 1.0)).length() < 1e-5);
    }
}
