//! 语义音频总线分层、防爆音动态处理参数（压缩器 + `-1.0 dBFS` 硬限幅）与纯 CPU 处理器。

/// 主总线硬限幅天花板（`-1.0 dBFS`）。
pub const HARD_LIMITER_CEILING_DBFS: f32 = -1.0;

/// `-1.0 dBFS` 对应的保守线性幅度上限（严格满足 `|sample| <= 0.891`）。
pub const HARD_LIMITER_CEILING_LINEAR: f32 = 0.891;

/// 默认同类音效最小冷却下限（毫秒）。
pub const DEFAULT_MIN_COOLDOWN_MS: u32 = 30;

/// 默认同类音效最大冷却上限（毫秒）。
pub const DEFAULT_MAX_COOLDOWN_MS: u32 = 60;

/// 默认淡出抢占下限（毫秒）。
pub const DEFAULT_MIN_FADE_OUT_MS: u32 = 10;

/// 默认淡出抢占上限（毫秒）。
pub const DEFAULT_MAX_FADE_OUT_MS: u32 = 20;

/// 引擎语义音频总线分组，按业务优先级隔离防饿死。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AudioBus {
    /// 背景音乐与环境音总线（`>10s` 流式 BGM 路由目标）。
    BgmAmbience,
    /// 世界高频战斗与环境短音效总线（默认开启冷却去重与音高微抖动）。
    WorldSfx,
    /// 玩家关键反馈总线（保底独立并发预算）。
    PlayerCritical,
    /// UI 交互反馈总线（最高优先级，永不被战斗音效抢占）。
    Ui,
}

impl AudioBus {
    /// 按确定性顺序排列的全部语义总线。
    pub const ALL: [Self; 4] = [
        Self::BgmAmbience,
        Self::WorldSfx,
        Self::PlayerCritical,
        Self::Ui,
    ];

    /// 返回总线的数值优先级（值越大优先级越高）。
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::BgmAmbience => 0,
            Self::WorldSfx => 1,
            Self::PlayerCritical => 2,
            Self::Ui => 3,
        }
    }

    /// 返回总线的英文诊断标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BgmAmbience => "bgm_ambience",
            Self::WorldSfx => "world_sfx",
            Self::PlayerCritical => "player_critical",
            Self::Ui => "ui",
        }
    }

    /// 返回该总线的默认并发、冷却、淡出与音高抖动策略。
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

/// 单个语义总线的并发、冷却、淡出抢占与音高微抖动策略。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioBusPolicy {
    /// 该总线允许的最大并发声部数。
    pub max_polyphony: usize,
    /// 同类 `cue_id` 音效的确定性冷却时间（毫秒，高频战斗音建议 `30..=60`）。
    pub cooldown_ms: u32,
    /// 同类 `cue_id` 在本总线允许同时存活的最大并发数（`0` 表示不单独限制）。
    pub max_same_cue: usize,
    /// 声部抢占或 `stop_all` 时应用的淡出时长（毫秒，建议 `10..=20`）。
    pub fade_out_ms: u32,
    /// 受控 RNG 驱动的音高微抖动比例（例如 `0.06` 表示 `±6%`）。
    pub pitch_jitter_ratio: f32,
    /// 总线线性增益（`0.0..=1.0`）。
    pub volume: f32,
}

impl AudioBusPolicy {
    /// 返回规范化后的安全策略（过滤非有限浮点并钳制合理边界）。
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

/// 主总线动态防爆音配置（压缩器 + 末级硬限幅天花板）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MasterDynamicsConfig {
    /// 压缩器阈值（dBFS，默认 `-6.0`）。
    pub compressor_threshold_db: f32,
    /// 压缩比（例如 `4.0` 表示 `4:1`）。
    pub compressor_ratio: f32,
    /// 压缩器起音时长（毫秒，默认 `5.0`）。
    pub compressor_attack_ms: f32,
    /// 压缩器释放时长（毫秒，默认 `80.0`）。
    pub compressor_release_ms: f32,
    /// 压缩器补偿增益（dB，默认 `0.0`）。
    pub compressor_makeup_gain_db: f32,
    /// 末级硬限幅天花板（dBFS，默认 `-1.0`）。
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
    /// Returns a sanitized copy with all fields finite and clamped to safe DSP bounds.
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

    /// 计算硬限幅天花板对应的线性幅值上限（钳制至 `(0.0, 1.0]`，默认 `-1.0 dBFS` 精确收敛为 `0.891`）。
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

    /// 计算压缩器阈值对应的线性幅值。
    #[must_use]
    pub fn threshold_linear(&self) -> f32 {
        if !self.compressor_threshold_db.is_finite() {
            return 0.501_187_2;
        }
        let db = self.compressor_threshold_db.clamp(-60.0, 0.0);
        10.0_f32.powf(db / 20.0)
    }
}

/// 纯 CPU 主总线压缩器与 `-1.0 dBFS` 硬限幅处理器（用于软件混音器与无头 DSP 回归测试）。
#[derive(Debug, Clone)]
pub struct MasterDynamicsProcessor {
    config: MasterDynamicsConfig,
    sample_rate_hz: u32,
    envelope: f32,
}

impl MasterDynamicsProcessor {
    /// 按指定采样率与动态配置构造处理器。
    #[must_use]
    pub fn new(sample_rate_hz: u32, config: MasterDynamicsConfig) -> Self {
        Self {
            config: config.sanitized(),
            sample_rate_hz: sample_rate_hz.max(8_000),
            envelope: 0.0,
        }
    }

    /// 返回当前动态配置。
    #[must_use]
    pub const fn config(&self) -> &MasterDynamicsConfig {
        &self.config
    }

    /// 返回当前生效的硬限幅线性幅值上限。
    #[must_use]
    pub fn ceiling_linear(&self) -> f32 {
        self.config.ceiling_linear()
    }

    /// 重置包络状态（用于清场或重新开始处理）。
    pub fn reset(&mut self) {
        self.envelope = 0.0;
    }

    /// 对单个采样执行压缩 + 末级硬限幅处理，确保输出有限且不超过天花板幅值。
    #[must_use]
    pub fn process_sample(&mut self, sample: f32) -> f32 {
        if !sample.is_finite() {
            return 0.0;
        }

        let level = sample.abs();
        let sr = self.sample_rate_hz as f32;
        let attack_secs = (self.config.compressor_attack_ms.max(0.1)) * 0.001;
        let release_secs = (self.config.compressor_release_ms.max(1.0)) * 0.001;
        let coeff = if level > self.envelope {
            (-1.0 / (attack_secs * sr)).exp()
        } else {
            (-1.0 / (release_secs * sr)).exp()
        };
        self.envelope = level + coeff * (self.envelope - level);
        if !self.envelope.is_finite() {
            self.envelope = 0.0;
        }

        let threshold = self.config.threshold_linear().max(1e-4);
        let ratio = if self.config.compressor_ratio.is_finite() {
            self.config.compressor_ratio.max(1.0)
        } else {
            4.0
        };

        let gain = if self.envelope > threshold {
            let over_db = 20.0 * (self.envelope / threshold).log10();
            let compressed_db = over_db / ratio;
            let reduction_db = compressed_db - over_db;
            10.0_f32.powf((reduction_db + self.config.compressor_makeup_gain_db) / 20.0)
        } else {
            10.0_f32.powf(self.config.compressor_makeup_gain_db / 20.0)
        };

        let ceiling = self.config.ceiling_linear();
        let processed = sample * gain;
        if !processed.is_finite() {
            0.0
        } else {
            processed.clamp(-ceiling, ceiling)
        }
    }

    /// 原地对采样切片执行压缩与末级硬限幅处理。
    pub fn process_slice(&mut self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self.process_sample(*sample);
        }
    }
}

/// 将线性增益（`0.0..=1.0`）转换为分贝值（`<= 0.001` 时返回静音 `-60.0 dB`）。
#[must_use]
pub fn linear_gain_to_db(gain: f32) -> f32 {
    if !gain.is_finite() || gain <= 0.001 {
        return -60.0;
    }
    (20.0 * gain.clamp(0.001, 2.0).log10()).clamp(-60.0, 6.0)
}
