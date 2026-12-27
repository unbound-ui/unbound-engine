pub const HARD_LIMITER_CEILING_DBFS: f32 = -1.0;

pub const HARD_LIMITER_CEILING_LINEAR: f32 = 0.891;

pub const DEFAULT_MIN_COOLDOWN_MS: u32 = 30;

pub const DEFAULT_MAX_COOLDOWN_MS: u32 = 60;

pub const DEFAULT_MIN_FADE_OUT_MS: u32 = 10;

pub const DEFAULT_MAX_FADE_OUT_MS: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioBus {
    BgmAmbience,
    WorldSfx,
    PlayerCritical,
    Ui,
}

impl AudioBus {
    pub const ALL: [Self; 4] = [
        Self::BgmAmbience,
        Self::WorldSfx,
        Self::PlayerCritical,
        Self::Ui,
    ];

    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::BgmAmbience => 0,
            Self::WorldSfx => 1,
            Self::PlayerCritical => 2,
            Self::Ui => 3,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BgmAmbience => "bgm_ambience",
            Self::WorldSfx => "world_sfx",
            Self::PlayerCritical => "player_critical",
            Self::Ui => "ui",
        }
    }

    #[must_use]
    pub const fn default_policy(self) -> AudioBusPolicy {
        match self {
            Self::Ui => AudioBusPolicy {
                max_polyphony: 4,
                cooldown_ms: 0,
                max_same_cue: 4,
                fade_out_ms: 10,
                pitch_jitter_ratio: 0.0,
                volume: 1.0,
            },
            Self::PlayerCritical => AudioBusPolicy {
                max_polyphony: 8,
                cooldown_ms: 30,
                max_same_cue: 4,
                fade_out_ms: 15,
                pitch_jitter_ratio: 0.02,
                volume: 1.0,
            },
            Self::WorldSfx => AudioBusPolicy {
                max_polyphony: 16,
                cooldown_ms: 45,
                max_same_cue: 4,
                fade_out_ms: 15,
                pitch_jitter_ratio: 0.06,
                volume: 1.0,
            },
            Self::BgmAmbience => AudioBusPolicy {
                max_polyphony: 4,
                cooldown_ms: 0,
                max_same_cue: 2,
                fade_out_ms: 20,
                pitch_jitter_ratio: 0.0,
                volume: 0.85,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioBusPolicy {
    pub max_polyphony: usize,
    pub cooldown_ms: u32,
    pub max_same_cue: usize,
    pub fade_out_ms: u32,
    pub pitch_jitter_ratio: f32,
    pub volume: f32,
}

impl AudioBusPolicy {
    #[must_use]
    pub fn sanitized(self) -> Self {
        let max_polyphony = self.max_polyphony.max(1);
        let max_same_cue = if self.max_same_cue == 0 {
            max_polyphony
        } else {
            self.max_same_cue.min(max_polyphony)
        };
        let fade_out_ms = self.fade_out_ms.clamp(1, 500);
        let pitch_jitter_ratio = if self.pitch_jitter_ratio.is_finite() {
            self.pitch_jitter_ratio.clamp(0.0, 0.25)
        } else {
            0.0
        };
        let volume = if self.volume.is_finite() {
            self.volume.clamp(0.0, 1.0)
        } else {
            1.0
        };
        Self {
            max_polyphony,
            cooldown_ms: self.cooldown_ms,
            max_same_cue,
            fade_out_ms,
            pitch_jitter_ratio,
            volume,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MasterDynamicsConfig {
    pub compressor_threshold_db: f32,
    pub compressor_ratio: f32,
    pub compressor_attack_ms: f32,
    pub compressor_release_ms: f32,
    pub compressor_makeup_gain_db: f32,
    pub hard_limiter_ceiling_dbfs: f32,
}

impl Default for MasterDynamicsConfig {
    fn default() -> Self {
        Self {
            compressor_threshold_db: -6.0,
            compressor_ratio: 4.0,
            compressor_attack_ms: 5.0,
            compressor_release_ms: 80.0,
            compressor_makeup_gain_db: 0.0,
            hard_limiter_ceiling_dbfs: HARD_LIMITER_CEILING_DBFS,
        }
    }
}

impl MasterDynamicsConfig {
    #[must_use]
    pub fn sanitized(self) -> Self {
        let defaults = Self::default();
        let compressor_threshold_db = if self.compressor_threshold_db.is_finite() {
            self.compressor_threshold_db.clamp(-60.0, 0.0)
        } else {
            defaults.compressor_threshold_db
        };
        let compressor_ratio = if self.compressor_ratio.is_finite() {
            self.compressor_ratio.clamp(1.0, 20.0)
        } else {
            defaults.compressor_ratio
        };
        let compressor_attack_ms = if self.compressor_attack_ms.is_finite() {
            self.compressor_attack_ms.clamp(0.1, 1_000.0)
        } else {
            defaults.compressor_attack_ms
        };
        let compressor_release_ms = if self.compressor_release_ms.is_finite() {
            self.compressor_release_ms.clamp(1.0, 5_000.0)
        } else {
            defaults.compressor_release_ms
        };
        let compressor_makeup_gain_db = if self.compressor_makeup_gain_db.is_finite() {
            self.compressor_makeup_gain_db.clamp(-24.0, 24.0)
        } else {
            defaults.compressor_makeup_gain_db
        };
        let hard_limiter_ceiling_dbfs = if self.hard_limiter_ceiling_dbfs.is_finite() {
            self.hard_limiter_ceiling_dbfs.clamp(-60.0, 0.0)
        } else {
            defaults.hard_limiter_ceiling_dbfs
        };
        Self {
            compressor_threshold_db,
            compressor_ratio,
            compressor_attack_ms,
            compressor_release_ms,
            compressor_makeup_gain_db,
            hard_limiter_ceiling_dbfs,
        }
    }

    #[must_use]
    pub fn ceiling_linear(&self) -> f32 {
        if !self.hard_limiter_ceiling_dbfs.is_finite() {
            return HARD_LIMITER_CEILING_LINEAR;
        }
        let db = self.hard_limiter_ceiling_dbfs.clamp(-60.0, 0.0);
        if (db - HARD_LIMITER_CEILING_DBFS).abs() <= 1e-5 {
            return HARD_LIMITER_CEILING_LINEAR;
        }
        10.0_f32.powf(db / 20.0).clamp(0.001, 1.0)
    }

    #[must_use]
    pub fn threshold_linear(&self) -> f32 {
        if !self.compressor_threshold_db.is_finite() {
            return 0.501_187_2;
        }
        let db = self.compressor_threshold_db.clamp(-60.0, 0.0);
        10.0_f32.powf(db / 20.0)
    }
}

#[derive(Debug, Clone)]
pub struct MasterDynamicsProcessor {
    config: MasterDynamicsConfig,
    sample_rate_hz: u32,
    envelope: f32,
    attack_coeff: f32,
    release_coeff: f32,
    threshold_linear: f32,
    safe_ratio: f32,
    makeup_gain_linear: f32,
    ceiling_linear: f32,
}

impl MasterDynamicsProcessor {
    #[must_use]
    pub fn new(sample_rate_hz: u32, config: MasterDynamicsConfig) -> Self {
        let clean_config = config.sanitized();
        let clean_sr = sample_rate_hz.max(8_000);
        let sr = clean_sr as f32;
        let attack_secs = (clean_config.compressor_attack_ms.max(0.1)) * 0.001;
        let release_secs = (clean_config.compressor_release_ms.max(1.0)) * 0.001;
        let attack_coeff = (-1.0 / (attack_secs * sr)).exp();
        let release_coeff = (-1.0 / (release_secs * sr)).exp();
        let threshold_linear = clean_config.threshold_linear().max(1e-4);
        let safe_ratio = if clean_config.compressor_ratio.is_finite() {
            clean_config.compressor_ratio.max(1.0)
        } else {
            4.0
        };
        let makeup_gain_linear = 10.0_f32.powf(clean_config.compressor_makeup_gain_db / 20.0);
        let ceiling_linear = clean_config.ceiling_linear();
        Self {
            config: clean_config,
            sample_rate_hz: clean_sr,
            envelope: 0.0,
            attack_coeff,
            release_coeff,
            threshold_linear,
            safe_ratio,
            makeup_gain_linear,
            ceiling_linear,
        }
    }

    #[must_use]
    pub const fn config(&self) -> &MasterDynamicsConfig {
        &self.config
    }

    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    #[must_use]
    pub const fn ceiling_linear(&self) -> f32 {
        self.ceiling_linear
    }

    pub fn reset(&mut self) {
        self.envelope = 0.0;
    }

    #[must_use]
    pub fn process_sample(&mut self, sample: f32) -> f32 {
        if !sample.is_finite() {
            return 0.0;
        }

        let level = sample.abs();
        let coeff = if level > self.envelope {
            self.attack_coeff
        } else {
            self.release_coeff
        };
        self.envelope = level + coeff * (self.envelope - level);
        if !self.envelope.is_finite() {
            self.envelope = 0.0;
        }

        let gain = if self.envelope > self.threshold_linear {
            let over_db = 20.0 * (self.envelope / self.threshold_linear).log10();
            let compressed_db = over_db / self.safe_ratio;
            let reduction_db = compressed_db - over_db;
            10.0_f32.powf((reduction_db + self.config.compressor_makeup_gain_db) / 20.0)
        } else {
            self.makeup_gain_linear
        };

        let processed = sample * gain;
        if !processed.is_finite() {
            0.0
        } else {
            processed.clamp(-self.ceiling_linear, self.ceiling_linear)
        }
    }

    pub fn process_slice(&mut self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self.process_sample(*sample);
        }
    }
}

#[must_use]
pub fn linear_gain_to_db(gain: f32) -> f32 {
    if !gain.is_finite() || gain <= 0.001 {
        return -60.0;
    }
    (20.0 * gain.clamp(0.001, 2.0).log10()).clamp(-60.0, 6.0)
}
