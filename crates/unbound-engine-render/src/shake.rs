use unbound_engine_core::Vec3;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CameraTraumaShakeConfig {
    pub decay_per_sec: f32,
    pub max_offset: Vec3,
    pub max_roll_rad: f32,
    pub base_frequency_hz: f32,
}

impl Default for CameraTraumaShakeConfig {
    fn default() -> Self {
        Self {
            decay_per_sec: 1.5,
            max_offset: Vec3::new(0.45, 0.35, 0.20),
            max_roll_rad: 0.08,
            base_frequency_hz: 11.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CameraShakeSample {
    pub offset: Vec3,
    pub roll_rad: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CameraTraumaShake {
    config: CameraTraumaShakeConfig,
    trauma: f32,
    phase: f32,
    last_sample: CameraShakeSample,
}

impl Default for CameraTraumaShake {
    fn default() -> Self {
        Self::new(CameraTraumaShakeConfig::default())
    }
}

impl CameraTraumaShake {
    #[must_use]
    pub fn new(config: CameraTraumaShakeConfig) -> Self {
        let defaults = CameraTraumaShakeConfig::default();
        let safe_config = CameraTraumaShakeConfig {
            decay_per_sec: sanitize_positive(config.decay_per_sec, defaults.decay_per_sec),
            max_offset: Vec3::new(
                sanitize_non_negative(config.max_offset.x, defaults.max_offset.x),
                sanitize_non_negative(config.max_offset.y, defaults.max_offset.y),
                sanitize_non_negative(config.max_offset.z, defaults.max_offset.z),
            ),
            max_roll_rad: sanitize_non_negative(config.max_roll_rad, defaults.max_roll_rad),
            base_frequency_hz: sanitize_positive(
                config.base_frequency_hz,
                defaults.base_frequency_hz,
            ),
        };
        Self {
            config: safe_config,
            trauma: 0.0,
            phase: 0.0,
            last_sample: CameraShakeSample::default(),
        }
    }

    #[inline]
    #[must_use]
    pub const fn config(&self) -> CameraTraumaShakeConfig {
        self.config
    }

    #[inline]
    #[must_use]
    pub const fn trauma(&self) -> f32 {
        self.trauma
    }

    #[inline]
    #[must_use]
    pub fn shake_intensity(&self) -> f32 {
        self.trauma * self.trauma
    }

    #[inline]
    #[must_use]
    pub const fn phase(&self) -> f32 {
        self.phase
    }

    #[inline]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.trauma > 0.0
    }

    #[inline]
    #[must_use]
    pub const fn last_sample(&self) -> CameraShakeSample {
        self.last_sample
    }

    #[inline]
    #[must_use]
    pub const fn offset(&self) -> Vec3 {
        self.last_sample.offset
    }

    #[inline]
    #[must_use]
    pub const fn roll_rad(&self) -> f32 {
        self.last_sample.roll_rad
    }

    pub fn add_trauma(&mut self, delta: f32) {
        if delta.is_finite() && delta > 0.0 {
            self.trauma = (self.trauma + delta).clamp(0.0, 1.0);
        }
    }

    pub fn set_trauma(&mut self, trauma: f32) {
        if trauma.is_finite() {
            self.trauma = trauma.clamp(0.0, 1.0);
            if self.trauma == 0.0 {
                self.last_sample = CameraShakeSample::default();
            }
        }
    }

    pub fn step(&mut self, fixed_dt: f32) -> CameraShakeSample {
        let dt = if fixed_dt.is_finite() && fixed_dt > 0.0 {
            fixed_dt
        } else {
            0.0
        };

        if self.trauma <= 0.0 {
            self.trauma = 0.0;
            self.last_sample = CameraShakeSample::default();
            return self.last_sample;
        }

        if dt > 0.0 {
            self.phase += dt * self.config.base_frequency_hz;
            if self.phase >= 1024.0 {
                self.phase = self.phase.rem_euclid(1024.0);
            }
            self.trauma = (self.trauma - self.config.decay_per_sec * dt).max(0.0);
        }

        if self.trauma <= 0.0 {
            self.trauma = 0.0;
            self.last_sample = CameraShakeSample::default();
            return self.last_sample;
        }

        let mag = self.trauma * self.trauma;
        let p = self.phase;

        let wx = 0.70 * triangle_wave(p + 0.07) + 0.30 * triangle_wave(p * 2.31 + 0.17);
        let wy = 0.70 * triangle_wave(p * 1.19 + 0.31) + 0.30 * triangle_wave(p * 2.67 + 0.53);
        let wz = 0.70 * triangle_wave(p * 0.89 + 0.61) + 0.30 * triangle_wave(p * 2.13 + 0.79);
        let wr = 0.70 * triangle_wave(p * 1.37 + 0.43) + 0.30 * triangle_wave(p * 2.83 + 0.11);

        let sample = CameraShakeSample {
            offset: Vec3::new(
                wx * self.config.max_offset.x * mag,
                wy * self.config.max_offset.y * mag,
                wz * self.config.max_offset.z * mag,
            ),
            roll_rad: wr * self.config.max_roll_rad * mag,
        };
        self.last_sample = sample;
        sample
    }

    pub fn reset_for_pie(&mut self) {
        self.trauma = 0.0;
        self.phase = 0.0;
        self.last_sample = CameraShakeSample::default();
    }
}

#[inline]
fn triangle_wave(cycles: f32) -> f32 {
    let frac = cycles.rem_euclid(1.0);
    if frac < 0.25 {
        frac * 4.0
    } else if frac < 0.75 {
        2.0 - frac * 4.0
    } else {
        frac * 4.0 - 4.0
    }
}

fn sanitize_positive(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        fallback
    }
}

fn sanitize_non_negative(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        fallback
    }
}
