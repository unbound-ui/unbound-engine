use core::f32::consts::TAU;

pub const DEFAULT_SAMPLE_RATE_HZ: u32 = 44_100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Waveform {
    Sine,
    Square,
    Triangle,
    Sawtooth,
    Noise,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Envelope {
    pub attack_secs: f32,
    pub decay_secs: f32,
    pub sustain_level: f32,
    pub release_secs: f32,
}

impl Envelope {
    #[must_use]
    pub const fn percussive(attack_secs: f32, release_secs: f32) -> Self {
        Self {
            attack_secs,
            decay_secs: 0.01,
            sustain_level: 0.35,
            release_secs,
        }
    }

    #[must_use]
    pub const fn chime(attack_secs: f32, release_secs: f32) -> Self {
        Self {
            attack_secs,
            decay_secs: 0.04,
            sustain_level: 0.55,
            release_secs,
        }
    }

    #[must_use]
    pub fn amplitude_at(&self, time_secs: f32, total_secs: f32) -> f32 {
        if !time_secs.is_finite() || !total_secs.is_finite() || total_secs <= 0.0 || time_secs < 0.0
        {
            return 0.0;
        }
        if time_secs >= total_secs {
            return 0.0;
        }

        let attack = if self.attack_secs.is_finite() {
            self.attack_secs.max(0.0)
        } else {
            0.0
        };
        let decay = if self.decay_secs.is_finite() {
            self.decay_secs.max(0.0)
        } else {
            0.0
        };
        let sustain = if self.sustain_level.is_finite() {
            self.sustain_level.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let release = if self.release_secs.is_finite() {
            self.release_secs.max(0.0).min(total_secs)
        } else {
            0.0
        };
        let release_start = (total_secs - release).max(0.0);

        let base = if attack > 0.0 && time_secs < attack {
            time_secs / attack
        } else if decay > 0.0 && time_secs < attack + decay {
            let decay_t = (time_secs - attack) / decay;
            1.0 + (sustain - 1.0) * decay_t
        } else {
            sustain
        };

        if release > 0.0 && time_secs >= release_start {
            let rel_t = ((time_secs - release_start) / release).clamp(0.0, 1.0);
            (base * (1.0 - rel_t)).clamp(0.0, 1.0)
        } else {
            base.clamp(0.0, 1.0)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SfxVoiceSpec {
    pub waveform: Waveform,
    pub start_freq_hz: f32,
    pub end_freq_hz: f32,
    pub delay_secs: f32,
    pub duration_secs: f32,
    pub gain: f32,
    pub envelope: Envelope,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SfxPatch {
    pub name: &'static str,
    pub voices: Vec<SfxVoiceSpec>,
}

impl SfxPatch {
    #[must_use]
    pub fn total_duration_secs(&self) -> f32 {
        self.voices
            .iter()
            .map(|voice| voice.delay_secs.max(0.0) + voice.duration_secs.max(0.0))
            .fold(0.0_f32, f32::max)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProceduralSynth {
    sample_rate_hz: u32,
}

impl Default for ProceduralSynth {
    fn default() -> Self {
        Self::new(DEFAULT_SAMPLE_RATE_HZ)
    }
}

impl ProceduralSynth {
    #[must_use]
    pub const fn new(sample_rate_hz: u32) -> Self {
        let clamped = if sample_rate_hz < 8_000 {
            8_000
        } else {
            sample_rate_hz
        };
        Self {
            sample_rate_hz: clamped,
        }
    }

    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    #[must_use]
    pub fn render_patch(&self, patch: &SfxPatch, gain: f32) -> Vec<f32> {
        let mut buffer = Vec::new();
        self.render_patch_into(patch, gain, &mut buffer);
        buffer
    }

    pub fn render_patch_into(&self, patch: &SfxPatch, gain: f32, out: &mut Vec<f32>) {
        out.clear();
        let clamped_gain = if gain.is_finite() {
            gain.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if clamped_gain <= 0.0 || patch.voices.is_empty() {
            return;
        }

        let total_secs = patch.total_duration_secs();
        if !total_secs.is_finite() || total_secs <= 0.0 {
            return;
        }

        let total_samples = (total_secs * self.sample_rate_hz as f32).ceil() as usize;
        if total_samples == 0 {
            return;
        }

        out.resize(total_samples, 0.0_f32);
        let inv_sr = 1.0 / self.sample_rate_hz as f32;

        for (voice_index, voice) in patch.voices.iter().enumerate() {
            let duration = voice.duration_secs.max(0.0);
            if duration <= 0.0 || !duration.is_finite() {
                continue;
            }
            if !voice.delay_secs.is_finite() {
                continue;
            }
            let start_sample = (voice.delay_secs.max(0.0) * self.sample_rate_hz as f32) as usize;
            let voice_samples = (duration * self.sample_rate_hz as f32).ceil() as usize;
            let end_sample = start_sample
                .saturating_add(voice_samples)
                .min(total_samples);
            if start_sample >= end_sample {
                continue;
            }
            let voice_gain = if voice.gain.is_finite() {
                voice.gain.clamp(0.0, 1.0) * clamped_gain
            } else {
                0.0
            };
            if voice_gain <= 0.0 {
                continue;
            }

            let mut phase = 0.0_f32;
            let mut rng_state = 0x9E37_79B9_u32
                .wrapping_mul((voice_index as u32).saturating_add(1))
                .wrapping_add(0x85EB_CA6B);

            for (offset, slot) in out[start_sample..end_sample].iter_mut().enumerate() {
                let t = offset as f32 * inv_sr;
                let progress = (t / duration).clamp(0.0, 1.0);
                let freq =
                    voice.start_freq_hz + (voice.end_freq_hz - voice.start_freq_hz) * progress;
                let safe_freq = if freq.is_finite() {
                    freq.clamp(20.0, 20_000.0)
                } else {
                    440.0
                };
                phase = (phase + safe_freq * inv_sr).fract();
                let env = voice.envelope.amplitude_at(t, duration);
                let raw = sample_waveform(voice.waveform, phase, &mut rng_state);
                *slot += raw * env * voice_gain;
            }
        }

        for sample in out.iter_mut() {
            if !sample.is_finite() {
                *sample = 0.0;
            } else {
                *sample = sample.clamp(-1.0, 1.0);
            }
        }
    }
}

fn sample_waveform(waveform: Waveform, phase: f32, rng_state: &mut u32) -> f32 {
    match waveform {
        Waveform::Sine => (phase * TAU).sin(),
        Waveform::Square => {
            if phase < 0.5 {
                1.0
            } else {
                -1.0
            }
        }
        Waveform::Triangle => 1.0 - 4.0 * (phase - 0.5).abs(),
        Waveform::Sawtooth => 2.0 * phase - 1.0,
        Waveform::Noise => {
            *rng_state = rng_state
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            let normalized = (*rng_state >> 9) as f32 / ((1_u32 << 23) as f32);
            normalized * 2.0 - 1.0
        }
    }
}
