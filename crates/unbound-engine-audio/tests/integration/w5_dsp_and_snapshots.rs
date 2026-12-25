//! Wave-5 纯 CPU 无头集成测试：
//! - 64+ 满载并发声部软限幅防削波与零 NaN/±Inf 断言；
//! - `SoftLimiter` + `OnePoleLowPass` 确定性 DSP 链验证；
//! - 多总线快照平滑交叉淡入淡出、优先级覆盖与双跑逐比特一致；
//! - 畸形参数（负采样率 / NaN 截止频率 / 负过渡时间）零 panic 清洗；
//! - PIE 退出零残留清场与初始状态/快照哈希精确还原。

use std::f32::consts::TAU;

use unbound_engine_audio::{
    AudioBus, AudioBusSnapshot, AudioBusSnapshotState, AudioCommand, AudioCommandEvent,
    AudioMixEngine, AudioPlayRequest, AudioRejectionReason, AudioService,
    DEFAULT_DSP_SAMPLE_RATE_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, Envelope, MAX_LPF_CUTOFF_HZ,
    MIN_LPF_CUTOFF_HZ, MasterDynamicsConfig, OnePoleLowPass, SfxPatch, SfxVoiceSpec, SoftLimiter,
    Waveform,
};

fn test_patch(name: &'static str, duration_secs: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 440.0,
            end_freq_hz: 520.0,
            delay_secs: 0.0,
            duration_secs,
            gain: 0.7,
            envelope: Envelope::percussive(0.005, 0.04),
        }],
    }
}

fn run_64_plus_voice_mix_pass() -> (Vec<f32>, f32, u64, u64) {
    let sample_rate = 48_000_u32;
    let mut engine =
        AudioMixEngine::with_max_voices(sample_rate, 96, MasterDynamicsConfig::default());
    engine.set_master_lowpass_cutoff_hz(Some(6_000.0));

    let buses = AudioBus::ALL;
    for idx in 0..72_usize {
        let bus = buses[idx % buses.len()];
        let freq = 180.0 + (idx as f32) * 37.5;
        let mut pcm = Vec::with_capacity(512);
        for s in 0..512_usize {
            let phase = TAU * freq * (s as f32 / sample_rate as f32);
            let mut val = phase.sin() * 0.95;
            if idx == 13 && s == 17 {
                val = f32::NAN;
            } else if idx == 29 && s == 64 {
                val = f32::INFINITY;
            } else if idx == 53 && s == 128 {
                val = f32::NEG_INFINITY;
            }
            pcm.push(val);
        }
        engine.push_pcm_on_bus(bus, pcm, sample_rate, 1.0);
    }

    assert!(
        engine.active_voice_count() >= 64,
        "should sustain at least 64 concurrent voices"
    );

    let mut interleaved = vec![0.0_f32; 512 * 2];
    engine.fill_interleaved(&mut interleaved, 2);

    (
        interleaved,
        engine.ceiling_linear(),
        engine.sanitized_sample_count(),
        engine.sanitized_input_count(),
    )
}

#[test]
fn w5_sixty_four_plus_voices_soft_limiter_prevents_clipping_and_non_finite() {
    let (run_a, ceiling_a, sanitized_samples_a, sanitized_inputs_a) = run_64_plus_voice_mix_pass();
    let (run_b, ceiling_b, sanitized_samples_b, sanitized_inputs_b) = run_64_plus_voice_mix_pass();

    assert_eq!(ceiling_a.to_bits(), ceiling_b.to_bits());
    assert_eq!(sanitized_samples_a, 3);
    assert_eq!(sanitized_samples_a, sanitized_samples_b);
    assert_eq!(sanitized_inputs_a, sanitized_inputs_b);
    assert!(ceiling_a <= 1.0);

    let mut max_abs = 0.0_f32;
    for (&a, &b) in run_a.iter().zip(run_b.iter()) {
        assert!(a.is_finite(), "mixed output must never contain NaN/Inf");
        assert!(
            (-1.0..=1.0).contains(&a),
            "soft-limited output {a} must stay within [-1.0, 1.0]"
        );
        assert!(
            a.abs() <= ceiling_a + 1e-6,
            "output {a} exceeded mixer ceiling {ceiling_a}"
        );
        assert_eq!(
            a.to_bits(),
            b.to_bits(),
            "two independent 64+ voice mix passes must be bit-identical"
        );
        max_abs = max_abs.max(a.abs());
    }
    assert!(
        max_abs > 0.25,
        "mixed 64+ voice signal should remain audible after soft limiting"
    );
}

#[test]
fn w5_one_pole_lowpass_and_soft_limiter_dsp_chain_determinism() {
    let sr = 48_000.0_f32;
    let limiter = SoftLimiter::new(0.65, 0.95).with_drive(1.5);
    let mut lpf_a = OnePoleLowPass::new(900.0, sr);
    let mut lpf_b = OnePoleLowPass::new(900.0, sr);

    let mut low_peak = 0.0_f32;
    let mut high_peak = 0.0_f32;
    let mut lpf_high = OnePoleLowPass::new(900.0, sr);

    for i in 0..1_024_usize {
        let t = i as f32 / sr;
        let low_sig = (TAU * 120.0 * t).sin();
        let high_sig = (TAU * 9_000.0 * t).sin();
        let out_a = limiter.process_sample(lpf_a.process_sample(low_sig * 4.0));
        let out_b = limiter.process_sample(lpf_b.process_sample(low_sig * 4.0));

        assert_eq!(out_a.to_bits(), out_b.to_bits());
        assert!(out_a.is_finite() && out_a.abs() <= 0.95);

        let hi_out = lpf_high.process_sample(high_sig);
        if i >= 256 {
            low_peak = low_peak.max(lpf_a.state().abs());
            high_peak = high_peak.max(hi_out.abs());
        }
    }

    assert!(low_peak > 2.5, "120 Hz signal should pass low-pass filter");
    assert!(
        high_peak < 0.2,
        "9 kHz signal should be strongly attenuated by 900 Hz one-pole LPF"
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotTraceStep {
    tick: u64,
    service_hash: u64,
    snapshot_hash: u64,
    dominant: Option<String>,
    bgm_gain_bits: u32,
    bgm_lpf_bits: u32,
    world_muted: bool,
}

fn run_snapshot_schedule_pass() -> Vec<SnapshotTraceStep> {
    let mut service = AudioService::headless();

    let gameplay = AudioBusSnapshot::new("gameplay", 0)
        .with_bus_params(AudioBus::BgmAmbience, 0.85, false, 20_000.0)
        .with_bus_params(AudioBus::WorldSfx, 1.0, false, 20_000.0);
    let ambient_cave = AudioBusSnapshot::new("ambient_cave", 2)
        .with_bus_params(AudioBus::BgmAmbience, 0.60, false, 4_000.0)
        .with_bus_params(AudioBus::WorldSfx, 0.80, false, 6_000.0);
    let underwater = AudioBusSnapshot::new("underwater", 5)
        .with_bus_params(AudioBus::BgmAmbience, 0.45, false, 1_100.0)
        .with_bus_params(AudioBus::WorldSfx, 0.50, false, 900.0);
    let pause_menu = AudioBusSnapshot::new("pause_menu", 10)
        .with_bus_params(AudioBus::BgmAmbience, 0.20, false, 700.0)
        .with_bus_params(AudioBus::WorldSfx, 0.0, true, 500.0)
        .with_bus_params(AudioBus::Ui, 1.0, false, 20_000.0);

    assert!(service.register_bus_snapshot(gameplay));
    assert!(service.register_bus_snapshot(ambient_cave));
    assert!(service.register_bus_snapshot(underwater));
    assert!(service.register_bus_snapshot(pause_menu));

    assert!(service.activate_bus_snapshot("gameplay", 0.0));
    assert_eq!(service.active_bus_snapshot_name(), Some("gameplay"));

    // 启动向 underwater (priority 5) 的平滑过渡（0.25s = 15 ticks at 60Hz）。
    assert!(service.activate_bus_snapshot("underwater", 0.25));
    assert_eq!(service.active_bus_snapshot_name(), Some("underwater"));
    assert!(service.is_bus_snapshot_transitioning());

    let mut trace = Vec::new();
    for tick in 1..=50_u64 {
        if tick == 10 {
            // 中途激活更高优先级 pause_menu (priority 10)，应抢占主导并启动新平滑过渡。
            let _ = service
                .consume_command_event(AudioCommandEvent {
                    sim_tick: tick,
                    event_seq: 1,
                    command: AudioCommand::ActivateBusSnapshot {
                        name: "pause_menu".to_owned(),
                        transition_secs: 0.2,
                    },
                })
                .expect("activate pause_menu command should succeed");
            assert_eq!(service.active_bus_snapshot_name(), Some("pause_menu"));
        } else if tick == 15 {
            // 激活更低优先级 ambient_cave (priority 2)，不得覆盖 pause_menu (priority 10)。
            assert!(service.activate_bus_snapshot("ambient_cave", 0.1));
            assert_eq!(service.active_bus_snapshot_name(), Some("pause_menu"));
        } else if tick == 28 {
            // pause_menu 已稳态静音 WorldSfx，此时播放 WorldSfx 应被静音拦截，Ui 正常播放。
            let muted_world = service
                .play(
                    AudioPlayRequest::procedural(
                        "world_blocked",
                        AudioBus::WorldSfx,
                        test_patch("w", 0.1),
                    ),
                    tick,
                )
                .expect("muted play should not error");
            assert_eq!(muted_world.rejection(), Some(AudioRejectionReason::Muted));

            let bgm_play = service
                .play(
                    AudioPlayRequest::procedural(
                        "bgm_muffled",
                        AudioBus::BgmAmbience,
                        test_patch("b", 0.2),
                    ),
                    tick,
                )
                .expect("bgm play should succeed")
                .handle()
                .expect("bgm should be played");
            assert!(
                (bgm_play.suggested_lpf_cutoff_hz - 700.0).abs() < 1.0,
                "active snapshot LPF cutoff should propagate to playback handle"
            );

            // 停用 pause_menu，应自动平滑回退到次高优先级 underwater (priority 5)。
            let _ = service
                .consume_command_event(AudioCommandEvent {
                    sim_tick: tick,
                    event_seq: 2,
                    command: AudioCommand::DeactivateBusSnapshot {
                        name: "pause_menu".to_owned(),
                        transition_secs: 0.2,
                    },
                })
                .expect("deactivate pause_menu command should succeed");
            assert_eq!(service.active_bus_snapshot_name(), Some("underwater"));
        }

        service.advance_sim_tick(tick);

        let bgm = service.bus_snapshot_state(AudioBus::BgmAmbience);
        let world = service.bus_snapshot_state(AudioBus::WorldSfx);
        trace.push(SnapshotTraceStep {
            tick,
            service_hash: service.state_hash(),
            snapshot_hash: service.snapshot_state_hash(),
            dominant: service.active_bus_snapshot_name().map(str::to_owned),
            bgm_gain_bits: bgm.gain.to_bits(),
            bgm_lpf_bits: bgm.lowpass_cutoff_hz.to_bits(),
            world_muted: world.muted,
        });
    }

    // 第 50 刻应已收敛至 underwater 稳态。
    assert!(!service.is_bus_snapshot_transitioning());
    let final_bgm = service.bus_snapshot_state(AudioBus::BgmAmbience);
    assert!((final_bgm.gain - 0.45).abs() < 1e-4);
    assert!((final_bgm.lowpass_cutoff_hz - 1_100.0).abs() < 1.0);

    trace
}

#[test]
fn w5_multi_snapshot_smooth_blending_priority_override_and_bit_exact_determinism() {
    let trace_a = run_snapshot_schedule_pass();
    let trace_b = run_snapshot_schedule_pass();

    assert_eq!(trace_a.len(), 50);
    assert_eq!(
        trace_a, trace_b,
        "dual-run multi-snapshot transitions and priority switches must be bit-identical"
    );

    // 验证初始向 underwater 过渡期间 BGM 增益与 LPF 单调平滑下降。
    let g1 = f32::from_bits(trace_a[0].bgm_gain_bits);
    let g5 = f32::from_bits(trace_a[4].bgm_gain_bits);
    let g9 = f32::from_bits(trace_a[8].bgm_gain_bits);
    assert!(
        g1 > g5 && g5 > g9,
        "BGM gain should smoothly decrease during crossfade"
    );

    let lpf1 = f32::from_bits(trace_a[0].bgm_lpf_bits);
    let lpf9 = f32::from_bits(trace_a[8].bgm_lpf_bits);
    assert!(
        lpf1 > lpf9,
        "BGM LPF cutoff should smoothly decrease during crossfade"
    );
}

#[test]
fn w5_malformed_dsp_and_snapshot_params_sanitized_without_panic() {
    // 1. 畸形采样率（负值 / 0 / -Inf）与 NaN/Inf/负截止频率：零 panic 清洗。
    let mut lpf_neg_sr = OnePoleLowPass::new(f32::NAN, -48_000.0);
    assert_eq!(lpf_neg_sr.sample_rate_hz(), DEFAULT_DSP_SAMPLE_RATE_HZ);
    assert!(
        (MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&lpf_neg_sr.cutoff_hz()),
        "NaN cutoff should sanitize to valid range"
    );
    lpf_neg_sr.set_cutoff_hz(f32::INFINITY);
    lpf_neg_sr.set_sample_rate_hz(f32::NEG_INFINITY);
    for bad_sample in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -10.0, 10.0] {
        assert!(lpf_neg_sr.process_sample(bad_sample).is_finite());
    }

    let mut lpf_zero_sr = OnePoleLowPass::new(-500.0, 0.0);
    assert_eq!(lpf_zero_sr.sample_rate_hz(), DEFAULT_DSP_SAMPLE_RATE_HZ);
    assert!(lpf_zero_sr.process_sample(0.5).is_finite());

    // 2. 畸形软限幅参数：零 panic 清洗并严格输出在 [-1.0, 1.0]。
    let limiter = SoftLimiter::new(f32::NAN, -2.0).with_drive(f32::INFINITY);
    assert!(limiter.ceiling() > 0.0 && limiter.ceiling() <= 1.0);
    for input in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1e30, -1e30] {
        let out = limiter.process_sample(input);
        assert!(out.is_finite() && (-1.0..=1.0).contains(&out));
    }

    // 3. 畸形快照参数与负过渡时间 / NaN 过渡时间：零 panic 清洗并计入遥测。
    let mut service = AudioService::headless();
    assert!(!service.register_bus_snapshot(AudioBusSnapshot::new("   ", 1)));

    let malformed_snap = AudioBusSnapshot::new("malformed", 3).with_bus(
        AudioBus::BgmAmbience,
        AudioBusSnapshotState::new(f32::NAN, false, f32::NEG_INFINITY),
    );
    assert!(service.register_bus_snapshot(malformed_snap));
    assert!(service.activate_bus_snapshot("malformed", -2.5));
    assert!(
        !service.is_bus_snapshot_transitioning(),
        "negative transition duration must sanitize to immediate snap"
    );

    let bgm = service.bus_snapshot_state(AudioBus::BgmAmbience);
    assert!(bgm.gain.is_finite() && (0.0..=1.0).contains(&bgm.gain));
    assert!(
        bgm.lowpass_cutoff_hz.is_finite()
            && (MIN_LPF_CUTOFF_HZ..=DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ)
                .contains(&bgm.lowpass_cutoff_hz)
    );

    assert!(service.deactivate_bus_snapshot("malformed", f32::NAN));
    assert!(!service.is_bus_snapshot_transitioning());
    assert!(
        service.telemetry().sanitized_input_count >= 3,
        "malformed snapshot & transition inputs must be counted in telemetry"
    );
}

#[test]
fn w5_pie_exit_clears_snapshot_transitions_and_restores_exact_hashes() {
    let mut service = AudioService::headless();

    // 编辑态基线：注册一个初始快照并记录进入 PIE 前的精确哈希。
    let editor_base = AudioBusSnapshot::new("editor_default", 0).with_bus_params(
        AudioBus::BgmAmbience,
        0.85,
        false,
        20_000.0,
    );
    assert!(service.register_bus_snapshot(editor_base));
    assert!(service.is_pie_clean());

    let pre_pie_state_hash = service.state_hash();
    let pre_pie_snapshot_hash = service.snapshot_state_hash();
    let pie_snapshot = service.capture_pie_snapshot();

    // 进入 PIE：注册运行时快照、触发中途平滑过渡并播放多总线声部。
    let pie_combat = AudioBusSnapshot::new("pie_combat", 8)
        .with_bus_params(AudioBus::BgmAmbience, 0.35, false, 1_500.0)
        .with_bus_params(AudioBus::WorldSfx, 0.9, false, 12_000.0);
    assert!(service.register_bus_snapshot(pie_combat));
    assert!(service.activate_bus_snapshot("pie_combat", 0.5));
    service.advance_sim_tick(1);
    service.advance_sim_tick(5);

    let _ = service
        .play(
            AudioPlayRequest::procedural("pie_sfx", AudioBus::WorldSfx, test_patch("p", 0.5)),
            5,
        )
        .expect("pie playback should succeed");

    assert!(service.is_bus_snapshot_transitioning());
    assert!(!service.is_pie_clean());
    assert_ne!(service.state_hash(), pre_pie_state_hash);
    assert_ne!(service.snapshot_state_hash(), pre_pie_snapshot_hash);

    // 退出 PIE：无损还原编辑态快照，彻底清除过渡态并精准还原哈希。
    service.restore_pie_snapshot(&pie_snapshot);

    assert!(service.is_pie_clean());
    assert!(!service.is_bus_snapshot_transitioning());
    assert_eq!(service.active_voices(), 0);
    assert_eq!(service.active_bus_snapshot_name(), None);
    assert!(service.snapshot_blender().snapshot("pie_combat").is_none());
    assert!(
        service
            .snapshot_blender()
            .snapshot("editor_default")
            .is_some()
    );
    assert_eq!(service.snapshot_state_hash(), pre_pie_snapshot_hash);
    assert_eq!(service.state_hash(), pre_pie_state_hash);
}
