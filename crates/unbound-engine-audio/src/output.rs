use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::backend::{
    AudioServiceBackend, BackendPlayParams, try_create_kira_hardware_backend,
    try_create_kira_mock_backend,
};
use crate::bus::{AudioBus, MasterDynamicsConfig, MasterDynamicsProcessor};
use crate::command::{AudioRouting, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, LoopConfig};
use crate::dsp::{OnePoleLowPass, SoftLimiter};
use crate::is_headless_ci_environment;
use crate::service::AudioDriver;
use crate::snapshot::AudioBusBlendedState;
use crate::synth::DEFAULT_SAMPLE_RATE_HZ;

pub const MAX_CONCURRENT_VOICES: usize = 16;

const STEAL_FADE_OUT_MS: f32 = 15.0;

const STEAL_FADE_IN_MS: f32 = 4.0;

const MAX_FADING_VOICES: usize = MAX_CONCURRENT_VOICES * 2;

#[derive(Debug, Clone)]
struct ActiveVoice {
    sequence_id: u64,
    samples: Vec<f32>,
    cursor: f64,
    step: f64,
    priority: u8,
    fade_in_elapsed_frames: usize,
    fade_in_total_frames: usize,
    fade_out_remaining_frames: Option<usize>,
    fade_out_total_frames: usize,
}

impl ActiveVoice {
    fn is_fading_out(&self) -> bool {
        self.fade_out_remaining_frames.is_some()
    }

    fn begin_fade_in(&mut self, fade_frames: usize) {
        self.fade_in_elapsed_frames = 0;
        self.fade_in_total_frames = fade_frames.max(1);
    }

    fn begin_fade_out(&mut self, fade_frames: usize) {
        let frames = fade_frames.max(1);
        if self.fade_out_remaining_frames.is_none() {
            self.fade_out_remaining_frames = Some(frames);
            self.fade_out_total_frames = frames;
        }
    }

    fn next_sample(&mut self) -> Option<f32> {
        let idx = self.cursor as usize;
        if idx >= self.samples.len() {
            return None;
        }
        let s0 = self.samples[idx];
        let s1 = self.samples.get(idx + 1).copied().unwrap_or(0.0);
        let frac = (self.cursor - (idx as f64)) as f32;
        let mut sample = if s0.is_finite() && s1.is_finite() {
            s0 + (s1 - s0) * frac
        } else {
            0.0
        };
        self.cursor += self.step;

        if self.fade_in_total_frames > 0 && self.fade_in_elapsed_frames < self.fade_in_total_frames
        {
            let gain = (self.fade_in_elapsed_frames as f32 / self.fade_in_total_frames as f32)
                .clamp(0.0, 1.0);
            sample *= gain;
            self.fade_in_elapsed_frames += 1;
        }

        if let Some(remaining) = self.fade_out_remaining_frames {
            if remaining == 0 {
                return None;
            }
            let gain =
                (remaining as f32 / self.fade_out_total_frames.max(1) as f32).clamp(0.0, 1.0);
            sample *= gain;
            self.fade_out_remaining_frames = Some(remaining - 1);
        }

        Some(if sample.is_finite() { sample } else { 0.0 })
    }

    fn is_finished(&self) -> bool {
        (self.cursor as usize) >= self.samples.len()
            || matches!(self.fade_out_remaining_frames, Some(0))
    }
}

#[derive(Debug)]
pub struct AudioMixEngine {
    device_sample_rate_hz: u32,
    max_concurrent_voices: usize,
    max_recycled_buffers: usize,
    next_sequence_id: u64,
    active_voices: Vec<ActiveVoice>,
    fading_voices: Vec<ActiveVoice>,
    recycled_buffers: Vec<Vec<f32>>,
    dynamics: MasterDynamicsProcessor,
    soft_limiter: SoftLimiter,
    master_lowpass: Option<OnePoleLowPass>,
    stolen_voices: u64,
    peak_abs_sample: f32,
    sanitized_inputs: u64,
    sanitized_samples: u64,
}

impl AudioMixEngine {
    #[must_use]
    pub fn new(device_sample_rate_hz: u32) -> Self {
        Self::with_dynamics(device_sample_rate_hz, MasterDynamicsConfig::default())
    }

    #[must_use]
    pub fn with_dynamics(device_sample_rate_hz: u32, dynamics: MasterDynamicsConfig) -> Self {
        Self::with_max_voices(device_sample_rate_hz, MAX_CONCURRENT_VOICES, dynamics)
    }

    #[must_use]
    pub fn with_max_voices(
        device_sample_rate_hz: u32,
        max_concurrent_voices: usize,
        dynamics: MasterDynamicsConfig,
    ) -> Self {
        let sr = device_sample_rate_hz.max(8_000);
        let max_voices = max_concurrent_voices.max(1);
        let max_fading = max_voices.saturating_mul(2).max(MAX_FADING_VOICES);
        let max_recycled = max_voices.saturating_add(max_fading);
        let dynamics_proc = MasterDynamicsProcessor::new(sr, dynamics);
        let ceiling = dynamics_proc.ceiling_linear();
        let soft_limiter = SoftLimiter::new(ceiling * 0.85, ceiling);
        Self {
            device_sample_rate_hz: sr,
            max_concurrent_voices: max_voices,
            max_recycled_buffers: max_recycled,
            next_sequence_id: 0,
            active_voices: Vec::with_capacity(max_voices),
            fading_voices: Vec::with_capacity(max_fading),
            recycled_buffers: Vec::with_capacity(max_recycled),
            dynamics: dynamics_proc,
            soft_limiter,
            master_lowpass: None,
            stolen_voices: 0,
            peak_abs_sample: 0.0,
            sanitized_inputs: 0,
            sanitized_samples: 0,
        }
    }

    #[must_use]
    pub const fn max_concurrent_voices(&self) -> usize {
        self.max_concurrent_voices
    }

    #[must_use]
    pub fn active_voice_sequences(&self) -> Vec<(u64, u8)> {
        self.active_voices
            .iter()
            .map(|voice| (voice.sequence_id, voice.priority))
            .collect()
    }

    #[must_use]
    pub const fn device_sample_rate_hz(&self) -> u32 {
        self.device_sample_rate_hz
    }

    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    #[must_use]
    pub fn active_voices_with_priority_at_least(&self, min_priority: u8) -> usize {
        self.active_voices
            .iter()
            .filter(|voice| voice.priority >= min_priority)
            .count()
    }

    #[must_use]
    pub fn fading_voice_count(&self) -> usize {
        self.fading_voices.len()
    }

    #[must_use]
    pub const fn stolen_voice_count(&self) -> u64 {
        self.stolen_voices
    }

    #[must_use]
    pub const fn peak_abs_sample(&self) -> f32 {
        self.peak_abs_sample
    }

    #[must_use]
    pub fn ceiling_linear(&self) -> f32 {
        self.dynamics
            .ceiling_linear()
            .min(self.soft_limiter.ceiling())
    }

    #[must_use]
    pub const fn soft_limiter(&self) -> SoftLimiter {
        self.soft_limiter
    }

    pub fn set_soft_limiter(&mut self, limiter: SoftLimiter) {
        self.soft_limiter = limiter;
    }

    pub fn set_master_lowpass_cutoff_hz(&mut self, cutoff_hz: Option<f32>) {
        match cutoff_hz {
            Some(hz) => {
                if !hz.is_finite() || hz <= 0.0 {
                    self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
                }
                match &mut self.master_lowpass {
                    Some(lpf) => lpf.set_cutoff_hz(hz),
                    None => {
                        self.master_lowpass =
                            Some(OnePoleLowPass::new(hz, self.device_sample_rate_hz as f32));
                    }
                }
            }
            None => {
                self.master_lowpass = None;
            }
        }
    }

    #[must_use]
    pub fn master_lowpass_cutoff_hz(&self) -> Option<f32> {
        self.master_lowpass.map(|lpf| lpf.cutoff_hz())
    }

    pub fn apply_bus_snapshot_state(&mut self, state: AudioBusBlendedState) {
        if state.lowpass_cutoff_hz < DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ - 1.0 {
            self.set_master_lowpass_cutoff_hz(Some(state.lowpass_cutoff_hz));
        } else {
            self.set_master_lowpass_cutoff_hz(None);
        }
    }

    #[must_use]
    pub const fn sanitized_input_count(&self) -> u64 {
        self.sanitized_inputs
    }

    #[must_use]
    pub const fn sanitized_sample_count(&self) -> u64 {
        self.sanitized_samples
    }

    fn take_recycled_buffer(&mut self, samples: &[f32]) -> Vec<f32> {
        let mut buf = if let Some(idx) = self
            .recycled_buffers
            .iter()
            .position(|b| b.capacity() >= samples.len())
        {
            self.recycled_buffers.swap_remove(idx)
        } else if let Some(reused) = self.recycled_buffers.pop() {
            reused
        } else {
            Vec::with_capacity(samples.len())
        };
        buf.clear();
        buf.extend_from_slice(samples);
        buf
    }

    fn recycle_buffer(&mut self, mut buf: Vec<f32>) {
        if self.recycled_buffers.len() < self.max_recycled_buffers && buf.capacity() > 0 {
            buf.clear();
            self.recycled_buffers.push(buf);
        }
    }

    pub fn push_pcm(&mut self, samples: Vec<f32>, source_sample_rate_hz: u32, priority: u8) {
        self.push_pcm_with_fade(samples, source_sample_rate_hz, priority, STEAL_FADE_OUT_MS);
    }

    pub fn push_pcm_slice(&mut self, samples: &[f32], source_sample_rate_hz: u32, priority: u8) {
        if samples.is_empty() {
            return;
        }
        let buf = self.take_recycled_buffer(samples);
        self.push_pcm_with_fade(buf, source_sample_rate_hz, priority, STEAL_FADE_OUT_MS);
    }

    pub fn push_pcm_on_bus(
        &mut self,
        bus: AudioBus,
        mut samples: Vec<f32>,
        source_sample_rate_hz: u32,
        gain: f32,
    ) {
        if !gain.is_finite() || gain <= 0.0 {
            self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
            self.recycle_buffer(samples);
            return;
        }
        if samples.is_empty() {
            self.recycle_buffer(samples);
            return;
        }
        let policy = bus.default_policy();
        let scale = (policy.volume * gain.clamp(0.0, 1.0)).clamp(0.0, 1.0);
        if scale <= 0.0 {
            self.recycle_buffer(samples);
            return;
        }
        if (scale - 1.0).abs() > 1e-6 {
            for sample in &mut samples {
                *sample *= scale;
            }
        }
        self.push_pcm_with_fade(
            samples,
            source_sample_rate_hz,
            bus.priority(),
            policy.fade_out_ms as f32,
        );
    }

    pub fn push_pcm_slice_on_bus(
        &mut self,
        bus: AudioBus,
        samples: &[f32],
        source_sample_rate_hz: u32,
        gain: f32,
    ) {
        if !gain.is_finite() || gain <= 0.0 {
            self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
            return;
        }
        if samples.is_empty() {
            return;
        }
        let policy = bus.default_policy();
        let scale = (policy.volume * gain.clamp(0.0, 1.0)).clamp(0.0, 1.0);
        if scale <= 0.0 {
            return;
        }
        let mut buf = self.take_recycled_buffer(samples);
        if (scale - 1.0).abs() > 1e-6 {
            for sample in &mut buf {
                *sample *= scale;
            }
        }
        self.push_pcm_with_fade(
            buf,
            source_sample_rate_hz,
            bus.priority(),
            policy.fade_out_ms as f32,
        );
    }

    fn push_pcm_with_fade(
        &mut self,
        mut samples: Vec<f32>,
        source_sample_rate_hz: u32,
        priority: u8,
        fade_out_ms: f32,
    ) {
        if samples.is_empty() {
            return;
        }
        let mut non_finite_count = 0_u64;
        for sample in &mut samples {
            if !sample.is_finite() {
                *sample = 0.0;
                non_finite_count = non_finite_count.saturating_add(1);
            }
        }
        if non_finite_count > 0 {
            self.sanitized_samples = self.sanitized_samples.saturating_add(non_finite_count);
            self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
        }
        let safe_fade_out_ms = if fade_out_ms.is_finite() {
            fade_out_ms.clamp(10.0, 20.0)
        } else {
            self.sanitized_inputs = self.sanitized_inputs.saturating_add(1);
            STEAL_FADE_OUT_MS
        };

        let step =
            f64::from(source_sample_rate_hz.max(8_000)) / f64::from(self.device_sample_rate_hz);
        let sequence_id = self.next_sequence_id;
        self.next_sequence_id = self.next_sequence_id.saturating_add(1);
        let mut new_voice = ActiveVoice {
            sequence_id,
            samples,
            cursor: 0.0,
            step,
            priority,
            fade_in_elapsed_frames: 0,
            fade_in_total_frames: 0,
            fade_out_remaining_frames: None,
            fade_out_total_frames: 0,
        };

        if self.active_voices.len() < self.max_concurrent_voices {
            self.active_voices.push(new_voice);
            return;
        }

        if let Some((victim_idx, victim)) = self
            .active_voices
            .iter()
            .enumerate()
            .min_by_key(|(_, voice)| (voice.priority, voice.sequence_id))
            && priority >= victim.priority
        {
            let fade_out_frames = ((self.device_sample_rate_hz as f32) * (safe_fade_out_ms * 0.001))
                .round()
                .max(1.0) as usize;
            let fade_in_frames = ((self.device_sample_rate_hz as f32) * (STEAL_FADE_IN_MS * 0.001))
                .round()
                .max(1.0) as usize;
            new_voice.begin_fade_in(fade_in_frames);

            let mut stolen = self.active_voices.remove(victim_idx);
            self.active_voices.push(new_voice);
            if !stolen.is_fading_out() {
                stolen.begin_fade_out(fade_out_frames);
            }
            let max_fading = self
                .max_concurrent_voices
                .saturating_mul(2)
                .max(MAX_FADING_VOICES);
            if self.fading_voices.len() >= max_fading {
                let oldest_fading = self
                    .fading_voices
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, voice)| {
                        (
                            voice.fade_out_remaining_frames.unwrap_or(0),
                            voice.priority,
                            voice.sequence_id,
                        )
                    })
                    .map(|(idx, _)| idx);
                if let Some(evict_idx) = oldest_fading {
                    let evicted = self.fading_voices.remove(evict_idx);
                    self.recycle_buffer(evicted.samples);
                }
            }
            self.fading_voices.push(stolen);
            self.stolen_voices = self.stolen_voices.saturating_add(1);
        } else {
            self.recycle_buffer(new_voice.samples);
        }
    }

    pub fn stop_all(&mut self) {
        for voice in self.active_voices.drain(..) {
            if self.recycled_buffers.len() < self.max_recycled_buffers
                && voice.samples.capacity() > 0
            {
                let mut buf = voice.samples;
                buf.clear();
                self.recycled_buffers.push(buf);
            }
        }
        for voice in self.fading_voices.drain(..) {
            if self.recycled_buffers.len() < self.max_recycled_buffers
                && voice.samples.capacity() > 0
            {
                let mut buf = voice.samples;
                buf.clear();
                self.recycled_buffers.push(buf);
            }
        }
        self.next_sequence_id = 0;
        self.dynamics.reset();
        if let Some(lpf) = &mut self.master_lowpass {
            lpf.reset();
        }
        self.peak_abs_sample = 0.0;
    }

    pub fn fill_interleaved(&mut self, output: &mut [f32], channels: usize) {
        let ch = channels.max(1);
        if self.active_voices.is_empty() && self.fading_voices.is_empty() {
            output.fill(0.0);
            return;
        }

        let mut chunks = output.chunks_exact_mut(ch);
        for frame in &mut chunks {
            let mut sum = 0.0_f32;
            for voice in &mut self.active_voices {
                if let Some(s) = voice.next_sample()
                    && s.is_finite()
                {
                    sum += s;
                }
            }
            for voice in &mut self.fading_voices {
                if let Some(s) = voice.next_sample()
                    && s.is_finite()
                {
                    sum += s;
                }
            }
            if let Some(lpf) = &mut self.master_lowpass {
                sum = lpf.process_sample(sum);
            }
            let compressed = self.dynamics.process_sample(sum);
            let sample = self.soft_limiter.process_sample(compressed);
            let abs_sample = sample.abs();
            if abs_sample > self.peak_abs_sample {
                self.peak_abs_sample = abs_sample;
            }
            for slot in frame {
                *slot = sample;
            }
        }
        chunks.into_remainder().fill(0.0);

        recycle_finished_voices(
            &mut self.active_voices,
            &mut self.recycled_buffers,
            self.max_recycled_buffers,
        );
        recycle_finished_voices(
            &mut self.fading_voices,
            &mut self.recycled_buffers,
            self.max_recycled_buffers,
        );
    }
}


fn recycle_finished_voices(
    voices: &mut Vec<ActiveVoice>,
    recycled_buffers: &mut Vec<Vec<f32>>,
    max_recycled: usize,
) {
    let mut write_idx = 0;
    let len = voices.len();
    for read_idx in 0..len {
        if voices[read_idx].is_finished() {
            let mut buf = std::mem::take(&mut voices[read_idx].samples);
            if recycled_buffers.len() < max_recycled && buf.capacity() > 0 {
                buf.clear();
                recycled_buffers.push(buf);
            }
        } else {
            if write_idx != read_idx {
                voices.swap(write_idx, read_idx);
            }
            write_idx += 1;
        }
    }
    voices.truncate(write_idx);
}

pub struct AudioOutputHandle {
    active: bool,
    device_sample_rate_hz: Option<u32>,
    init_error: Option<String>,
    backend: Option<Mutex<Box<dyn AudioServiceBackend>>>,
    next_voice_id: AtomicU64,
    pushed_voice_count: AtomicU64,
}

impl fmt::Debug for AudioOutputHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioOutputHandle")
            .field("active", &self.active)
            .field("device_sample_rate_hz", &self.device_sample_rate_hz)
            .field("init_error", &self.init_error)
            .field(
                "pushed_voice_count",
                &self.pushed_voice_count.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl AudioOutputHandle {
    #[must_use]
    pub const fn none() -> Self {
        Self {
            active: false,
            device_sample_rate_hz: None,
            init_error: None,
            backend: None,
            next_voice_id: AtomicU64::new(1),
            pushed_voice_count: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn try_open_default() -> Self {
        let driver = AudioDriver::from_env_and_args(std::iter::empty::<&str>());
        if driver == AudioDriver::Null
            || (driver == AudioDriver::Auto && is_headless_ci_environment())
        {
            return Self::none();
        }
        if driver == AudioDriver::KiraMock {
            return Self::try_open_mock();
        }

        let dynamics = MasterDynamicsConfig::default();
        match try_create_kira_hardware_backend(&dynamics) {
            Ok(backend) => Self {
                active: true,
                device_sample_rate_hz: Some(DEFAULT_SAMPLE_RATE_HZ),
                init_error: None,
                backend: Some(Mutex::new(backend)),
                next_voice_id: AtomicU64::new(1),
                pushed_voice_count: AtomicU64::new(0),
            },
            Err(err) => {
                let reason = err.to_string();
                eprintln!(
                    "[unbound-engine-audio] hardware audio output unavailable, falling back to silent mode: {reason}"
                );
                Self {
                    active: false,
                    device_sample_rate_hz: None,
                    init_error: Some(reason),
                    backend: None,
                    next_voice_id: AtomicU64::new(1),
                    pushed_voice_count: AtomicU64::new(0),
                }
            }
        }
    }

    #[must_use]
    pub fn try_open_mock() -> Self {
        let dynamics = MasterDynamicsConfig::default();
        match try_create_kira_mock_backend(&dynamics) {
            Ok(backend) => Self {
                active: true,
                device_sample_rate_hz: Some(DEFAULT_SAMPLE_RATE_HZ),
                init_error: None,
                backend: Some(Mutex::new(backend)),
                next_voice_id: AtomicU64::new(1),
                pushed_voice_count: AtomicU64::new(0),
            },
            Err(err) => Self {
                active: false,
                device_sample_rate_hz: None,
                init_error: Some(err.to_string()),
                backend: None,
                next_voice_id: AtomicU64::new(1),
                pushed_voice_count: AtomicU64::new(0),
            },
        }
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    #[must_use]
    pub const fn device_sample_rate_hz(&self) -> Option<u32> {
        self.device_sample_rate_hz
    }

    #[must_use]
    pub fn last_init_error(&self) -> Option<&str> {
        self.init_error.as_deref()
    }

    #[must_use]
    pub fn pushed_voice_count(&self) -> u64 {
        self.pushed_voice_count.load(Ordering::Relaxed)
    }

    pub fn push_pcm(&self, mut samples: Vec<f32>, source_sample_rate_hz: u32, priority: u8) {
        if !self.active || samples.is_empty() {
            return;
        }
        let Some(backend_mutex) = &self.backend else {
            return;
        };
        for sample in &mut samples {
            if !sample.is_finite() {
                *sample = 0.0;
            }
        }
        let bus = match priority {
            0 => AudioBus::BgmAmbience,
            1 => AudioBus::WorldSfx,
            2 => AudioBus::PlayerCritical,
            _ => AudioBus::Ui,
        };
        let voice_id = self.next_voice_id.fetch_add(1, Ordering::Relaxed);
        let params = BackendPlayParams {
            voice_id,
            bus,
            routing: AudioRouting::StaticSound,
            gain: 1.0,
            pitch: 1.0,
            loop_config: LoopConfig::default(),
            pcm: Some((samples, source_sample_rate_hz.max(8_000))),
            file_path: None,
            occlusion_factor: 0.0,
            suggested_lpf_cutoff_hz: DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
        };
        if let Ok(mut guard) = backend_mutex.lock()
            && guard.play(params).is_ok()
        {
            self.pushed_voice_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AudioMixEngine, MAX_CONCURRENT_VOICES};
    use crate::bus::HARD_LIMITER_CEILING_LINEAR;

    #[test]
    fn mix_engine_resamples_fans_out_and_limits_to_ceiling() {
        let mut engine = AudioMixEngine::new(48_000);
        engine.push_pcm(vec![0.9; 128], 44_100, 3);
        engine.push_pcm(vec![0.9; 128], 44_100, 3);
        assert_eq!(engine.active_voice_count(), 2);

        let mut buf = vec![0.0_f32; 64];
        engine.fill_interleaved(&mut buf, 2);
        for frame in buf.as_chunks::<2>().0 {
            assert!((frame[0] - frame[1]).abs() < 1e-6);
            assert!(frame[0].is_finite());
            assert!(frame[0].abs() <= HARD_LIMITER_CEILING_LINEAR);
            assert!(frame[0] > 0.5);
        }

        let mut drain = vec![0.0_f32; 1024];
        engine.fill_interleaved(&mut drain, 2);
        assert_eq!(engine.active_voice_count(), 0);
    }

    #[test]
    fn mix_engine_enforces_voice_cap_with_fade_out_stealing() {
        let mut engine = AudioMixEngine::new(44_100);
        for _ in 0..MAX_CONCURRENT_VOICES {
            engine.push_pcm(vec![0.8; 2048], 44_100, 1);
        }
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);

        engine.push_pcm(vec![0.5; 2048], 44_100, 0);
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);
        assert_eq!(engine.stolen_voice_count(), 0);

        engine.push_pcm(vec![0.8; 2048], 44_100, 5);
        assert_eq!(engine.active_voice_count(), MAX_CONCURRENT_VOICES);
        assert_eq!(engine.stolen_voice_count(), 1);
        assert_eq!(engine.fading_voice_count(), 1);

        let mut buf = vec![0.0_f32; 512];
        engine.fill_interleaved(&mut buf, 1);
        assert!(
            buf.iter()
                .all(|&s| s.is_finite() && s.abs() <= HARD_LIMITER_CEILING_LINEAR)
        );
        for pair in buf.windows(2) {
            assert!((pair[1] - pair[0]).abs() < 0.5);
        }
    }

    #[test]
    fn output_handle_none_is_inactive_and_ignores_pcm() {
        let handle = super::AudioOutputHandle::none();
        assert!(!handle.is_active());
        assert_eq!(handle.device_sample_rate_hz(), None);
        assert_eq!(handle.last_init_error(), None);
        handle.push_pcm(vec![0.5; 64], 44_100, 3);
        assert_eq!(handle.pushed_voice_count(), 0);
    }

    #[cfg(feature = "audio-output")]
    #[test]
    fn output_handle_mock_is_active_and_routes_pcm_to_kira_backend() {
        let handle = super::AudioOutputHandle::try_open_mock();
        assert!(
            handle.is_active(),
            "mock audio output handle must be active when audio-output feature is enabled"
        );
        assert_eq!(
            handle.device_sample_rate_hz(),
            Some(crate::synth::DEFAULT_SAMPLE_RATE_HZ)
        );
        assert_eq!(handle.last_init_error(), None);

        handle.push_pcm(Vec::new(), 44_100, 2);
        assert_eq!(handle.pushed_voice_count(), 0);

        handle.push_pcm(vec![0.25, f32::NAN, -0.25, f32::INFINITY], 44_100, 3);
        assert_eq!(handle.pushed_voice_count(), 1);

        for (idx, priority) in [0_u8, 1, 2].into_iter().enumerate() {
            handle.push_pcm(vec![0.15; 32], 44_100, priority);
            assert_eq!(handle.pushed_voice_count(), (idx + 2) as u64);
        }
    }

    #[cfg(not(feature = "audio-output"))]
    #[test]
    fn output_handle_mock_reports_init_error_when_audio_output_disabled() {
        let handle = super::AudioOutputHandle::try_open_mock();
        assert!(!handle.is_active());
        assert_eq!(handle.device_sample_rate_hz(), None);
        assert!(
            handle
                .last_init_error()
                .is_some_and(|msg| !msg.trim().is_empty()),
            "disabled audio-output feature must expose diagnostic init error"
        );
        handle.push_pcm(vec![0.25; 32], 44_100, 3);
        assert_eq!(handle.pushed_voice_count(), 0);
    }
}
