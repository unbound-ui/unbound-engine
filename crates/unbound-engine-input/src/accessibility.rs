use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant, Vec2};

use crate::types::{
    ActionId, ActionSnapshot, ActionValue, DeadzoneConfig, DigitalState, canonical_f32,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeadzoneShape {
    #[default]
    Radial,
    Axial,
}

impl DeadzoneShape {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Radial => 0,
            Self::Axial => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum DeadzonePreset {
    None,
    Precise,
    #[default]
    Standard,
    Relaxed,
    AxialStandard,
    AxialRelaxed,
    Custom {
        shape: DeadzoneShape,
        inner: f32,
        outer: f32,
    },
}

impl DeadzonePreset {
    #[must_use]
    pub const fn shape(self) -> DeadzoneShape {
        match self {
            Self::None | Self::Precise | Self::Standard | Self::Relaxed => DeadzoneShape::Radial,
            Self::AxialStandard | Self::AxialRelaxed => DeadzoneShape::Axial,
            Self::Custom { shape, .. } => shape,
        }
    }

    #[must_use]
    pub fn sanitized_bounds(self) -> (f32, f32) {
        let (raw_inner, raw_outer) = match self {
            Self::None => (0.0, 1.0),
            Self::Precise => (0.08, 0.98),
            Self::Standard | Self::AxialStandard => (0.15, 0.95),
            Self::Relaxed | Self::AxialRelaxed => (0.25, 0.90),
            Self::Custom { inner, outer, .. } => (inner, outer),
        };
        let cfg = DeadzoneConfig::new(raw_inner, raw_outer);
        (canonical_f32(cfg.inner), canonical_f32(cfg.outer))
    }

    #[must_use]
    pub fn to_deadzone_config(self) -> DeadzoneConfig {
        let (inner, outer) = self.sanitized_bounds();
        DeadzoneConfig { inner, outer }
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        match self {
            Self::Custom { shape, .. } => {
                let (inner, outer) = self.sanitized_bounds();
                Self::Custom {
                    shape,
                    inner,
                    outer,
                }
            }
            other => other,
        }
    }

    fn write_hash(self, hasher: &mut DeterministicHasher) {
        let (inner, outer) = self.sanitized_bounds();
        hasher.write_bytes(&[self.shape().to_u8()]);
        hasher.write_f32(inner);
        hasher.write_f32(outer);
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        let (inner, outer) = self.sanitized_bounds();
        hasher.write_bytes(&[self.shape().to_u8()]);
        hasher.write_f32(inner);
        hasher.write_f32(outer);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResponseCurve {
    #[default]
    Linear,
    Quadratic,
    Cubic,
    SCurve,
}

impl ResponseCurve {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Linear => 0,
            Self::Quadratic => 1,
            Self::Cubic => 2,
            Self::SCurve => 3,
        }
    }

    #[must_use]
    pub fn eval(self, raw_t: f32) -> f32 {
        if !raw_t.is_finite() {
            return 0.0;
        }
        let t = raw_t.clamp(0.0, 1.0);
        let y = match self {
            Self::Linear => t,
            Self::Quadratic => t * t,
            Self::Cubic => t * t * t,
            Self::SCurve => t * t * (3.0 - 2.0 * t),
        };
        canonical_f32(y.clamp(0.0, 1.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StickResponseConfig {
    pub deadzone: DeadzonePreset,
    pub curve: ResponseCurve,
    pub sensitivity: f32,
    pub invert_x: bool,
    pub invert_y: bool,
}

impl Default for StickResponseConfig {
    fn default() -> Self {
        Self {
            deadzone: DeadzonePreset::Standard,
            curve: ResponseCurve::Linear,
            sensitivity: 1.0,
            invert_x: false,
            invert_y: false,
        }
    }
}

impl StickResponseConfig {
    #[must_use]
    pub fn new(deadzone: DeadzonePreset, curve: ResponseCurve) -> Self {
        Self {
            deadzone: deadzone.sanitized(),
            curve,
            sensitivity: 1.0,
            invert_x: false,
            invert_y: false,
        }
    }

    #[must_use]
    pub fn with_sensitivity(mut self, sensitivity: f32) -> Self {
        self.sensitivity = sanitize_sensitivity(sensitivity);
        self
    }

    #[must_use]
    pub const fn with_invert(mut self, invert_x: bool, invert_y: bool) -> Self {
        self.invert_x = invert_x;
        self.invert_y = invert_y;
        self
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            deadzone: self.deadzone.sanitized(),
            curve: self.curve,
            sensitivity: sanitize_sensitivity(self.sensitivity),
            invert_x: self.invert_x,
            invert_y: self.invert_y,
        }
    }

    #[must_use]
    pub fn remap_axis_1d(&self, raw: f32) -> f32 {
        if !raw.is_finite() {
            return 0.0;
        }
        let signed = if self.invert_x { -raw } else { raw };
        let (inner, outer) = self.deadzone.sanitized_bounds();
        let sensitivity = sanitize_sensitivity(self.sensitivity);
        remap_scalar(signed, inner, outer, self.curve, sensitivity)
    }

    #[must_use]
    pub fn remap_stick_2d(&self, raw: Vec2) -> Vec2 {
        if !raw.x.is_finite() || !raw.y.is_finite() {
            return Vec2::ZERO;
        }
        let v = Vec2::new(
            if self.invert_x { -raw.x } else { raw.x },
            if self.invert_y { -raw.y } else { raw.y },
        );
        let (inner, outer) = self.deadzone.sanitized_bounds();
        let sensitivity = sanitize_sensitivity(self.sensitivity);

        match self.deadzone.shape() {
            DeadzoneShape::Radial => {
                let max_abs = v.x.abs().max(v.y.abs());
                if !max_abs.is_finite() || max_abs <= f32::EPSILON {
                    return Vec2::ZERO;
                }
                let scaled = Vec2::new(v.x / max_abs, v.y / max_abs);
                let unit_len = scaled.length();
                if !unit_len.is_finite() || unit_len <= f32::EPSILON {
                    return Vec2::ZERO;
                }
                let dir = Vec2::new(scaled.x / unit_len, scaled.y / unit_len);
                let len = max_abs * unit_len;
                let linear = if !len.is_finite() {
                    1.0
                } else if len <= inner {
                    return Vec2::ZERO;
                } else {
                    let span = outer - inner;
                    if span <= f32::EPSILON {
                        1.0
                    } else {
                        ((len - inner) / span).clamp(0.0, 1.0)
                    }
                };
                let curved = (self.curve.eval(linear) * sensitivity).clamp(0.0, 1.0);
                clamp_unit_vec2(Vec2::new(dir.x * curved, dir.y * curved))
            }
            DeadzoneShape::Axial => {
                let rx = remap_scalar(v.x, inner, outer, self.curve, sensitivity);
                let ry = remap_scalar(v.y, inner, outer, self.curve, sensitivity);
                clamp_unit_vec2(Vec2::new(rx, ry))
            }
        }
    }

    fn write_hash(&self, hasher: &mut DeterministicHasher) {
        self.deadzone.write_hash(hasher);
        hasher.write_bytes(&[
            self.curve.to_u8(),
            u8::from(self.invert_x),
            u8::from(self.invert_y),
        ]);
        hasher.write_f32(sanitize_sensitivity(self.sensitivity));
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.deadzone.write_blake3(hasher);
        hasher.write_bytes(&[
            self.curve.to_u8(),
            u8::from(self.invert_x),
            u8::from(self.invert_y),
        ]);
        hasher.write_f32(sanitize_sensitivity(self.sensitivity));
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToggleFocusPolicy {
    #[default]
    ReleaseOnFocusLoss,
    PreserveOnFocusLoss,
}

impl ToggleFocusPolicy {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::ReleaseOnFocusLoss => 0,
            Self::PreserveOnFocusLoss => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldToToggleRule {
    pub enabled: bool,
    pub focus_policy: ToggleFocusPolicy,
}

impl Default for HoldToToggleRule {
    fn default() -> Self {
        Self {
            enabled: true,
            focus_policy: ToggleFocusPolicy::ReleaseOnFocusLoss,
        }
    }
}

impl HoldToToggleRule {
    #[must_use]
    pub const fn enabled() -> Self {
        Self {
            enabled: true,
            focus_policy: ToggleFocusPolicy::ReleaseOnFocusLoss,
        }
    }

    #[must_use]
    pub const fn with_focus_policy(focus_policy: ToggleFocusPolicy) -> Self {
        Self {
            enabled: true,
            focus_policy,
        }
    }
}

#[derive(Debug, Clone)]
struct InputAccessibilityPieSnapshot {
    hold_to_toggle: BTreeMap<ActionId, HoldToToggleRule>,
    axis_1d_curves: BTreeMap<ActionId, StickResponseConfig>,
    axis_2d_curves: BTreeMap<ActionId, StickResponseConfig>,
    default_stick_curve: Option<StickResponseConfig>,
}

#[derive(Debug, Clone, Default)]
pub struct InputAccessibilityLayer {
    hold_to_toggle: BTreeMap<ActionId, HoldToToggleRule>,
    latched_toggles: BTreeSet<ActionId>,
    axis_1d_curves: BTreeMap<ActionId, StickResponseConfig>,
    axis_2d_curves: BTreeMap<ActionId, StickResponseConfig>,
    default_stick_curve: Option<StickResponseConfig>,
    pie_snapshot: Option<Box<InputAccessibilityPieSnapshot>>,
}

impl InputAccessibilityLayer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_pristine(&self) -> bool {
        self.hold_to_toggle.is_empty()
            && self.latched_toggles.is_empty()
            && self.axis_1d_curves.is_empty()
            && self.axis_2d_curves.is_empty()
            && self.default_stick_curve.is_none()
    }

    pub fn set_hold_to_toggle(&mut self, action: ActionId, rule: HoldToToggleRule) {
        if !rule.enabled {
            self.latched_toggles.remove(&action);
        }
        self.hold_to_toggle.insert(action, rule);
    }

    pub fn remove_hold_to_toggle(&mut self, action: ActionId) -> bool {
        self.latched_toggles.remove(&action);
        self.hold_to_toggle.remove(&action).is_some()
    }

    #[must_use]
    pub fn is_toggled(&self, action: ActionId) -> bool {
        self.latched_toggles.contains(&action)
    }

    #[must_use]
    pub fn latched_toggle_count(&self) -> usize {
        self.latched_toggles.len()
    }

    pub fn set_axis_1d_curve(&mut self, action: ActionId, config: StickResponseConfig) {
        self.axis_1d_curves.insert(action, config.sanitized());
    }

    pub fn remove_axis_1d_curve(&mut self, action: ActionId) -> bool {
        self.axis_1d_curves.remove(&action).is_some()
    }

    pub fn set_axis_2d_curve(&mut self, action: ActionId, config: StickResponseConfig) {
        self.axis_2d_curves.insert(action, config.sanitized());
    }

    pub fn remove_axis_2d_curve(&mut self, action: ActionId) -> bool {
        self.axis_2d_curves.remove(&action).is_some()
    }

    pub fn set_default_stick_curve(&mut self, config: Option<StickResponseConfig>) {
        self.default_stick_curve = config.map(StickResponseConfig::sanitized);
    }

    #[must_use]
    pub const fn default_stick_curve(&self) -> Option<StickResponseConfig> {
        self.default_stick_curve
    }

    pub fn apply_snapshot(&mut self, snapshot: &mut ActionSnapshot, focus_lost: bool) {
        for (&action_id, value) in &mut snapshot.actions {
            match value {
                ActionValue::Axis1D(v) => {
                    let clean = if let Some(cfg) = self.axis_1d_curves.get(&action_id) {
                        cfg.remap_axis_1d(*v)
                    } else {
                        canonical_f32(*v)
                    };
                    *v = clean;
                }
                ActionValue::Axis2D(v) => {
                    let cfg_opt = self
                        .axis_2d_curves
                        .get(&action_id)
                        .copied()
                        .or(self.default_stick_curve);
                    let clean = if let Some(cfg) = cfg_opt {
                        cfg.remap_stick_2d(*v)
                    } else {
                        Vec2::new(canonical_f32(v.x), canonical_f32(v.y))
                    };
                    *v = clean;
                }
                ActionValue::Digital(_) => {}
            }
        }

        let mut updates: Vec<(ActionId, DigitalState)> = Vec::new();
        for (&action_id, &rule) in &self.hold_to_toggle {
            if !rule.enabled {
                continue;
            }
            let raw_digital = match snapshot.actions.get(&action_id) {
                Some(ActionValue::Digital(d)) => Some(*d),
                Some(_) => continue,
                None => None,
            };

            let was_latched = self.latched_toggles.contains(&action_id);
            let mut next_latched = was_latched;
            let mut next_state = DigitalState {
                pressed: was_latched,
                just_pressed: false,
                just_released: false,
            };

            if focus_lost {
                match rule.focus_policy {
                    ToggleFocusPolicy::ReleaseOnFocusLoss => {
                        if was_latched {
                            next_latched = false;
                            next_state = DigitalState {
                                pressed: false,
                                just_pressed: false,
                                just_released: true,
                            };
                        } else {
                            next_state = DigitalState::default();
                        }
                    }
                    ToggleFocusPolicy::PreserveOnFocusLoss => {
                        next_state = DigitalState {
                            pressed: was_latched,
                            just_pressed: false,
                            just_released: false,
                        };
                    }
                }
            } else if let Some(raw) = raw_digital
                && raw.just_pressed
            {
                next_latched = !was_latched;
                next_state = DigitalState {
                    pressed: next_latched,
                    just_pressed: next_latched,
                    just_released: !next_latched,
                };
            }

            if next_latched {
                self.latched_toggles.insert(action_id);
            } else {
                self.latched_toggles.remove(&action_id);
            }

            if raw_digital.is_some()
                || next_state.pressed
                || next_state.just_pressed
                || next_state.just_released
            {
                updates.push((action_id, next_state));
            }
        }

        for (action_id, state) in updates {
            snapshot.set(action_id, ActionValue::Digital(state));
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.latched_toggles.clear();
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.hold_to_toggle.len() as u64);
        for (action, rule) in &self.hold_to_toggle {
            hasher.write_u32(action.0);
            hasher.write_bytes(&[u8::from(rule.enabled), rule.focus_policy.to_u8()]);
        }
        hasher.write_u64(self.latched_toggles.len() as u64);
        for action in &self.latched_toggles {
            hasher.write_u32(action.0);
        }
        hasher.write_u64(self.axis_1d_curves.len() as u64);
        for (action, cfg) in &self.axis_1d_curves {
            hasher.write_u32(action.0);
            cfg.write_hash(&mut hasher);
        }
        hasher.write_u64(self.axis_2d_curves.len() as u64);
        for (action, cfg) in &self.axis_2d_curves {
            hasher.write_u32(action.0);
            cfg.write_hash(&mut hasher);
        }
        match self.default_stick_curve {
            None => hasher.write_bytes(&[0]),
            Some(cfg) => {
                hasher.write_bytes(&[1]);
                cfg.write_hash(&mut hasher);
            }
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.hold_to_toggle.len() as u64);
        for (action, rule) in &self.hold_to_toggle {
            hasher.write_u32(action.0);
            hasher.write_bytes(&[u8::from(rule.enabled), rule.focus_policy.to_u8()]);
        }
        hasher.write_u64(self.latched_toggles.len() as u64);
        for action in &self.latched_toggles {
            hasher.write_u32(action.0);
        }
        hasher.write_u64(self.axis_1d_curves.len() as u64);
        for (action, cfg) in &self.axis_1d_curves {
            hasher.write_u32(action.0);
            cfg.write_blake3(hasher);
        }
        hasher.write_u64(self.axis_2d_curves.len() as u64);
        for (action, cfg) in &self.axis_2d_curves {
            hasher.write_u32(action.0);
            cfg.write_blake3(hasher);
        }
        match self.default_stick_curve {
            None => hasher.write_bytes(&[0]),
            Some(cfg) => {
                hasher.write_bytes(&[1]);
                cfg.write_blake3(hasher);
            }
        }
    }
}

impl PieParticipant for InputAccessibilityLayer {
    fn participant_name(&self) -> &'static str {
        "input_accessibility"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(InputAccessibilityPieSnapshot {
            hold_to_toggle: self.hold_to_toggle.clone(),
            axis_1d_curves: self.axis_1d_curves.clone(),
            axis_2d_curves: self.axis_2d_curves.clone(),
            default_stick_curve: self.default_stick_curve,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.hold_to_toggle = snapshot.hold_to_toggle;
            self.axis_1d_curves = snapshot.axis_1d_curves;
            self.axis_2d_curves = snapshot.axis_2d_curves;
            self.default_stick_curve = snapshot.default_stick_curve;
            self.latched_toggles.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

#[must_use]
fn sanitize_sensitivity(sensitivity: f32) -> f32 {
    if !sensitivity.is_finite() || sensitivity <= 0.0 {
        1.0
    } else {
        canonical_f32(sensitivity.clamp(0.05, 4.0))
    }
}

#[must_use]
fn remap_scalar(
    signed: f32,
    inner: f32,
    outer: f32,
    curve: ResponseCurve,
    sensitivity: f32,
) -> f32 {
    if !signed.is_finite() {
        return 0.0;
    }
    let abs_val = signed.abs();
    if abs_val <= inner {
        return 0.0;
    }
    let span = outer - inner;
    let linear = if span <= f32::EPSILON {
        1.0
    } else {
        ((abs_val - inner) / span).clamp(0.0, 1.0)
    };
    let curved = (curve.eval(linear) * sensitivity).clamp(0.0, 1.0);
    canonical_f32(curved.copysign(signed))
}

#[must_use]
fn clamp_unit_vec2(v: Vec2) -> Vec2 {
    let x = canonical_f32(v.x);
    let y = canonical_f32(v.y);
    let len_sq = x * x + y * y;
    if !len_sq.is_finite() {
        return Vec2::ZERO;
    }
    if len_sq > 1.0 {
        let len = len_sq.sqrt();
        if !len.is_finite() || len <= f32::EPSILON {
            return Vec2::ZERO;
        }
        Vec2::new(canonical_f32(x / len), canonical_f32(y / len))
    } else {
        Vec2::new(x, y)
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::Vec2;

    use super::{DeadzonePreset, DeadzoneShape, ResponseCurve, StickResponseConfig};

    #[test]
    fn response_curves_monotonic_bounded_and_nan_immune() {
        let curves = [
            ResponseCurve::Linear,
            ResponseCurve::Quadratic,
            ResponseCurve::Cubic,
            ResponseCurve::SCurve,
        ];
        for curve in curves {
            assert_eq!(curve.eval(0.0).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(-0.0).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(1.0).to_bits(), 1.0_f32.to_bits());
            assert_eq!(curve.eval(f32::NAN).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(f32::INFINITY).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(f32::NEG_INFINITY).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(-5.0).to_bits(), 0.0_f32.to_bits());
            assert_eq!(curve.eval(5.0).to_bits(), 1.0_f32.to_bits());

            let mut prev = 0.0_f32;
            for step in 1..=20 {
                let t = step as f32 / 20.0;
                let y = curve.eval(t);
                assert!(y.is_finite());
                assert!(y >= prev);
                assert!(y <= 1.0);
                prev = y;
            }
        }

        assert!((ResponseCurve::Linear.eval(0.5) - 0.5).abs() < 1e-6);
        assert!((ResponseCurve::Quadratic.eval(0.5) - 0.25).abs() < 1e-6);
        assert!((ResponseCurve::Cubic.eval(0.5) - 0.125).abs() < 1e-6);
        assert!((ResponseCurve::SCurve.eval(0.5) - 0.5).abs() < 1e-6);
        assert!(ResponseCurve::SCurve.eval(0.25) < 0.25);
        assert!(ResponseCurve::SCurve.eval(0.75) > 0.75);
    }

    #[test]
    fn radial_and_axial_presets_sanitize_extreme_values() {
        let radial = StickResponseConfig::new(DeadzonePreset::Standard, ResponseCurve::Quadratic);
        assert_eq!(radial.deadzone.shape(), DeadzoneShape::Radial);
        assert_eq!(radial.remap_stick_2d(Vec2::new(f32::NAN, 0.5)), Vec2::ZERO);
        assert_eq!(
            radial.remap_stick_2d(Vec2::new(f32::INFINITY, f32::NEG_INFINITY)),
            Vec2::ZERO
        );
        let huge = radial.remap_stick_2d(Vec2::new(f32::MAX, f32::MAX));
        assert!(huge.x.is_finite() && huge.y.is_finite());
        assert!(huge.length() <= 1.0 + 1e-6);

        let axial = StickResponseConfig::new(DeadzonePreset::AxialStandard, ResponseCurve::Linear);
        assert_eq!(axial.deadzone.shape(), DeadzoneShape::Axial);
        let cardinal = axial.remap_stick_2d(Vec2::new(0.55, 0.10));
        assert!(cardinal.x > 0.4 && cardinal.x < 0.6);
        assert_eq!(cardinal.y.to_bits(), 0.0_f32.to_bits());
    }
}

fn encode_stick_response_config(cfg: &StickResponseConfig, w: &mut crate::time_machine::BinWriter) {
    match cfg.deadzone {
        DeadzonePreset::None => w.write_u8(0),
        DeadzonePreset::Precise => w.write_u8(1),
        DeadzonePreset::Standard => w.write_u8(2),
        DeadzonePreset::Relaxed => w.write_u8(3),
        DeadzonePreset::AxialStandard => w.write_u8(4),
        DeadzonePreset::AxialRelaxed => w.write_u8(5),
        DeadzonePreset::Custom {
            shape,
            inner,
            outer,
        } => {
            w.write_u8(6);
            w.write_u8(shape.to_u8());
            w.write_f32(inner);
            w.write_f32(outer);
        }
    }
    w.write_u8(cfg.curve.to_u8());
    w.write_f32(cfg.sensitivity);
    w.write_bool(cfg.invert_x);
    w.write_bool(cfg.invert_y);
}

fn decode_stick_response_config(
    r: &mut crate::time_machine::BinReader<'_>,
) -> Result<StickResponseConfig, String> {
    let deadzone = match r.read_u8()? {
        0 => DeadzonePreset::None,
        1 => DeadzonePreset::Precise,
        2 => DeadzonePreset::Standard,
        3 => DeadzonePreset::Relaxed,
        4 => DeadzonePreset::AxialStandard,
        5 => DeadzonePreset::AxialRelaxed,
        6 => {
            let shape = match r.read_u8()? {
                0 => DeadzoneShape::Radial,
                1 => DeadzoneShape::Axial,
                other => return Err(format!("invalid DeadzoneShape tag {other}")),
            };
            let inner = r.read_f32()?;
            let outer = r.read_f32()?;
            DeadzonePreset::Custom {
                shape,
                inner,
                outer,
            }
        }
        other => return Err(format!("invalid DeadzonePreset tag {other}")),
    };
    let curve = match r.read_u8()? {
        0 => ResponseCurve::Linear,
        1 => ResponseCurve::Quadratic,
        2 => ResponseCurve::Cubic,
        3 => ResponseCurve::SCurve,
        other => return Err(format!("invalid ResponseCurve tag {other}")),
    };
    let sensitivity = r.read_f32()?;
    let invert_x = r.read_bool()?;
    let invert_y = r.read_bool()?;
    Ok(StickResponseConfig {
        deadzone,
        curve,
        sensitivity,
        invert_x,
        invert_y,
    })
}

impl InputAccessibilityLayer {
    pub(crate) fn encode_snapshot(&self, w: &mut crate::time_machine::BinWriter) {
        w.write_usize(self.hold_to_toggle.len());
        for (&action, rule) in &self.hold_to_toggle {
            w.write_u32(action.0);
            w.write_bool(rule.enabled);
            w.write_u8(rule.focus_policy.to_u8());
        }

        w.write_usize(self.latched_toggles.len());
        for &action in &self.latched_toggles {
            w.write_u32(action.0);
        }

        w.write_usize(self.axis_1d_curves.len());
        for (&action, cfg) in &self.axis_1d_curves {
            w.write_u32(action.0);
            encode_stick_response_config(cfg, w);
        }

        w.write_usize(self.axis_2d_curves.len());
        for (&action, cfg) in &self.axis_2d_curves {
            w.write_u32(action.0);
            encode_stick_response_config(cfg, w);
        }

        match &self.default_stick_curve {
            None => w.write_u8(0),
            Some(cfg) => {
                w.write_u8(1);
                encode_stick_response_config(cfg, w);
            }
        }
    }

    pub(crate) fn decode_snapshot(
        r: &mut crate::time_machine::BinReader<'_>,
    ) -> Result<Self, String> {
        let toggle_len = r.read_len()?;
        let mut hold_to_toggle = BTreeMap::new();
        for _ in 0..toggle_len {
            let action = ActionId(r.read_u32()?);
            let enabled = r.read_bool()?;
            let focus_policy = match r.read_u8()? {
                0 => ToggleFocusPolicy::ReleaseOnFocusLoss,
                1 => ToggleFocusPolicy::PreserveOnFocusLoss,
                other => return Err(format!("invalid ToggleFocusPolicy tag {other}")),
            };
            hold_to_toggle.insert(
                action,
                HoldToToggleRule {
                    enabled,
                    focus_policy,
                },
            );
        }

        let latched_len = r.read_len()?;
        let mut latched_toggles = BTreeSet::new();
        for _ in 0..latched_len {
            latched_toggles.insert(ActionId(r.read_u32()?));
        }

        let c1_len = r.read_len()?;
        let mut axis_1d_curves = BTreeMap::new();
        for _ in 0..c1_len {
            let action = ActionId(r.read_u32()?);
            let cfg = decode_stick_response_config(r)?;
            axis_1d_curves.insert(action, cfg);
        }

        let c2_len = r.read_len()?;
        let mut axis_2d_curves = BTreeMap::new();
        for _ in 0..c2_len {
            let action = ActionId(r.read_u32()?);
            let cfg = decode_stick_response_config(r)?;
            axis_2d_curves.insert(action, cfg);
        }

        let default_stick_curve = match r.read_u8()? {
            0 => None,
            1 => Some(decode_stick_response_config(r)?),
            other => return Err(format!("invalid Option<StickResponseConfig> tag {other}")),
        };

        Ok(Self {
            hold_to_toggle,
            latched_toggles,
            axis_1d_curves,
            axis_2d_curves,
            default_stick_curve,
            pie_snapshot: None,
        })
    }
}
