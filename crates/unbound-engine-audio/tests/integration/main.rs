//! `unbound-engine-audio` 纯 CPU 无头集成测试：覆盖 `AC-AUD-01..03`、`AudioService`、防爆音护栏、3D 衰减、占位合成器路由、PIE 零残留清理与 `kira 0.12.x` 混音图。

use unbound_engine_audio::{
    AttenuationCurve, AudioBackendKind, AudioBus, AudioBusPolicy, AudioCommandEvent, AudioDriver,
    AudioError, AudioListenerState, AudioMixEngine, AudioPlayOutcome, AudioPlayRequest,
    AudioPlugin, AudioRejectionReason, AudioRouting, AudioService, AudioServiceConfig, AudioSource,
    Envelope, HARD_LIMITER_CEILING_LINEAR, LoopConfig, SfxPatch, SfxVoiceSpec, SpatialAudioParams,
    Waveform,
};
use unbound_engine_core::{EngineApp, Stage, System, SystemContext, Vec3};

fn sample_patch(name: &'static str, duration_secs: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 440.0,
            end_freq_hz: 660.0,
            delay_secs: 0.0,
            duration_secs,
            gain: 0.6,
            envelope: Envelope::percussive(0.005, 0.03),
        }],
    }
}

#[test]
fn cli_null_driver_selects_zero_hardware_null_backend() {
    let driver = AudioDriver::from_cli_args(["game-bin", "--audio-driver=null"]);
    assert_eq!(driver, AudioDriver::Null);

    let driver_split = AudioDriver::from_cli_args(["game-bin", "--audio-driver", "null"]);
    assert_eq!(driver_split, AudioDriver::Null);

    let mut service = AudioService::from_cli_args(["game-bin", "--audio-driver=null"]);
    assert!(service.is_null_backend());
    assert_eq!(service.backend_kind(), AudioBackendKind::Null);

    let outcome = service
        .play_synth_patch("ui_click", AudioBus::Ui, sample_patch("click", 0.08), 1)
        .expect("procedural playback should succeed on null backend");
    assert!(outcome.handle().is_some());
    assert_eq!(service.telemetry().played_on(AudioBus::Ui), 1);
    assert_eq!(service.telemetry().synth_routed_count, 1);
    assert_eq!(service.telemetry().static_routed_count, 1);
}

#[test]
fn cooldown_deduplication_and_bus_priority_prevent_starvation() {
    let mut service = AudioService::headless();

    // 同 sim_tick 注入 100 个同类 WorldSfx + 1 个 Ui + 1 个 PlayerCritical。
    for _ in 0..100 {
        let req =
            AudioPlayRequest::procedural("hit_metal", AudioBus::WorldSfx, sample_patch("hit", 0.2));
        let _ = service
            .play(req, 10)
            .expect("world sfx play should not error");
    }

    let ui_out = service
        .play(
            AudioPlayRequest::procedural("ui_confirm", AudioBus::Ui, sample_patch("ui", 0.1)),
            10,
        )
        .expect("ui play should succeed");
    let player_out = service
        .play(
            AudioPlayRequest::procedural(
                "player_dash",
                AudioBus::PlayerCritical,
                sample_patch("dash", 0.15),
            ),
            10,
        )
        .expect("player critical play should succeed");

    assert!(ui_out.handle().is_some());
    assert!(player_out.handle().is_some());
    assert_eq!(service.telemetry().played_on(AudioBus::Ui), 1);
    assert_eq!(service.telemetry().played_on(AudioBus::PlayerCritical), 1);
    assert_eq!(service.telemetry().played_on(AudioBus::WorldSfx), 1);
    assert!(service.telemetry().dropped_by_cooldown >= 99);
    assert!(
        service.telemetry().peak_voices_on(AudioBus::WorldSfx)
            <= service.bus_policy(AudioBus::WorldSfx).max_polyphony
    );

    // 推进 2 刻（33.3ms < 45ms 默认冷却）仍应被冷却拦截。
    let still_cooled = service
        .play(
            AudioPlayRequest::procedural("hit_metal", AudioBus::WorldSfx, sample_patch("hit", 0.2)),
            12,
        )
        .expect("cooldown check should not error");
    assert_eq!(
        still_cooled.rejection(),
        Some(AudioRejectionReason::Cooldown)
    );

    // 推进 3 刻（50ms >= 45ms 冷却）应恢复允许播放。
    let allowed = service
        .play(
            AudioPlayRequest::procedural("hit_metal", AudioBus::WorldSfx, sample_patch("hit", 0.2)),
            13,
        )
        .expect("post-cooldown play should succeed");
    assert!(allowed.handle().is_some());
    assert_eq!(service.telemetry().played_on(AudioBus::WorldSfx), 2);
}

#[test]
fn per_bus_max_polyphony_steals_with_fade_out_without_touching_higher_buses() {
    let config = AudioServiceConfig::headless().with_bus_policy(
        AudioBus::WorldSfx,
        AudioBusPolicy {
            max_polyphony: 3,
            cooldown_ms: 0,
            max_same_cue: 3,
            fade_out_ms: 15,
            pitch_jitter_ratio: 0.05,
            volume: 1.0,
        },
    );
    let mut service = AudioService::new(config);

    // 先在 Ui 总线播放 1 个长音，验证不会被 WorldSfx 溢出抢占。
    let _ = service
        .play(
            AudioPlayRequest::procedural("ui_open", AudioBus::Ui, sample_patch("ui_open", 2.0)),
            1,
        )
        .expect("ui play should succeed");
    assert_eq!(service.active_voices_on(AudioBus::Ui), 1);

    // 连续在 WorldSfx 注入 5 个不同 cue，超过 max_polyphony = 3 触发 2 次淡出抢占。
    for idx in 0..5 {
        let cue = format!("sfx_{idx}");
        let req = AudioPlayRequest::procedural(cue, AudioBus::WorldSfx, sample_patch("sfx", 1.5));
        let out = service.play(req, 1).expect("world sfx should succeed");
        assert!(out.handle().is_some());
    }

    assert_eq!(service.active_voices_on(AudioBus::WorldSfx), 3);
    assert_eq!(service.active_voices_on(AudioBus::Ui), 1);
    assert_eq!(service.telemetry().stolen_voices, 2);
    assert_eq!(service.telemetry().last_fade_out_ms, Some(15));
}

#[test]
fn pitch_jitter_is_deterministic_under_same_rng_seed() {
    let mut a = AudioService::new(AudioServiceConfig::headless().with_rng_seed(42));
    let mut b = AudioService::new(AudioServiceConfig::headless().with_rng_seed(42));

    let mut pitches_a = Vec::new();
    let mut pitches_b = Vec::new();
    for idx in 0..8 {
        let cue = format!("impact_{idx}");
        let out_a = a
            .play(
                AudioPlayRequest::procedural(
                    cue.clone(),
                    AudioBus::WorldSfx,
                    sample_patch("imp", 0.1),
                ),
                idx,
            )
            .expect("service a play");
        let out_b = b
            .play(
                AudioPlayRequest::procedural(cue, AudioBus::WorldSfx, sample_patch("imp", 0.1)),
                idx,
            )
            .expect("service b play");
        pitches_a.push(out_a.handle().expect("handle a").effective_pitch.to_bits());
        pitches_b.push(out_b.handle().expect("handle b").effective_pitch.to_bits());
    }

    assert_eq!(pitches_a, pitches_b);
    assert!(
        pitches_a.iter().any(|&bits| bits != 1.0_f32.to_bits()),
        "world sfx should apply non-zero pitch micro-jitter"
    );
}

#[test]
fn static_vs_streaming_routing_and_ogg_wav_seamless_loop_guardrail() {
    let mut service = AudioService::headless();

    // <5s 短音效走 StaticSoundData。
    let short_sfx = AudioPlayRequest::sfx_file("footstep", "assets/sfx/step.wav", Some(0.45));
    let short_out = service
        .play(short_sfx, 1)
        .expect("short wav sfx should route to static");
    assert_eq!(
        short_out.handle().expect("short handle").routing,
        AudioRouting::StaticSound
    );

    // >10s BGM（OGG）允许无缝循环且走 StreamingSoundData。
    let bgm_ogg = AudioPlayRequest::bgm_file("theme_forest", "assets/bgm/forest.ogg", Some(95.0));
    let bgm_out = service
        .play(bgm_ogg, 2)
        .expect("ogg bgm should route to streaming and allow seamless loop");
    assert_eq!(
        bgm_out.handle().expect("bgm handle").routing,
        AudioRouting::StreamingSound
    );
    assert_eq!(service.telemetry().static_routed_count, 1);
    assert_eq!(service.telemetry().streaming_routed_count, 1);

    // 非 OGG/WAV（MP3）开启无缝循环必须显式报错拒绝。
    let invalid_loop =
        AudioPlayRequest::bgm_file("theme_mp3", "assets/bgm/bad_loop.mp3", Some(60.0));
    let err = service
        .play(invalid_loop, 3)
        .expect_err("mp3 seamless loop must be rejected");
    assert_eq!(err, AudioError::UnsupportedLoopFormat { format: "mp3" });
    assert_eq!(service.telemetry().unsupported_loop_format_count, 1);

    // 非循环 MP3 仍可正常按流式播放。
    let non_loop_mp3 = AudioPlayRequest::new(
        "voiceover_mp3",
        AudioBus::BgmAmbience,
        AudioSource::file("assets/vo/intro.mp3", Some(18.0)),
    )
    .with_loop(LoopConfig::none());
    let vo_out = service
        .play(non_loop_mp3, 4)
        .expect("non-looping mp3 should be allowed");
    assert_eq!(
        vo_out.handle().expect("vo handle").routing,
        AudioRouting::StreamingSound
    );
}

#[test]
fn fixed_update_sim_tick_idempotency_and_pie_stop_all_cleanup() {
    struct EmitFixedAudioSystem;

    impl System for EmitFixedAudioSystem {
        fn name(&self) -> &'static str {
            "test::emit_fixed_audio"
        }

        fn run(&mut self, ctx: &mut SystemContext<'_>) {
            let tick = ctx.time.tick;
            let req = AudioPlayRequest::procedural(
                "laser_shot",
                AudioBus::PlayerCritical,
                sample_patch("laser", 2.0),
            );
            // 故意在同一 sim_tick 发射两条相同 (sim_tick, event_seq = 0) 的幂等事件。
            ctx.events
                .send(AudioCommandEvent::play(tick, 0, req.clone()));
            ctx.events.send(AudioCommandEvent::play(tick, 0, req));
        }
    }

    let mut app = EngineApp::new();
    app.add_plugin(AudioPlugin::headless());
    app.add_boxed_system(Stage::FixedUpdate, 0, Box::new(EmitFixedAudioSystem));
    app.initialize();

    let report = app.step_frame(1.0 / 60.0);
    assert_eq!(report.fixed_steps, 1);

    let service = app
        .resources()
        .get::<AudioService>()
        .expect("AudioService resource must be registered by AudioPlugin");
    assert_eq!(service.telemetry().played_on(AudioBus::PlayerCritical), 1);
    assert_eq!(service.telemetry().dropped_by_sim_tick_dedup, 1);
    assert_eq!(service.active_voices(), 1);

    // 模拟 PIE 退出一键静音清场。
    let service_mut = app
        .resources_mut()
        .get_mut::<AudioService>()
        .expect("AudioService resource must be mutable");
    service_mut.stop_all();
    assert_eq!(service_mut.active_voices(), 0);
    assert_eq!(service_mut.telemetry().stop_all_count, 1);

    // 清场后冷却表应被重置，同一 cue 在同一 tick 可立即重新播放。
    let replay = service_mut
        .play(
            AudioPlayRequest::procedural(
                "laser_shot",
                AudioBus::PlayerCritical,
                sample_patch("laser", 0.2),
            ),
            1,
        )
        .expect("play after stop_all should succeed");
    assert!(matches!(replay, AudioPlayOutcome::Played(_)));
}

#[test]
fn spatial_3d_attenuation_monotonic_and_early_culling() {
    let mut service = AudioService::headless();
    service.set_listener(AudioListenerState {
        position: Vec3::ZERO,
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });

    for curve in [
        AttenuationCurve::Linear,
        AttenuationCurve::InverseDistance,
        AttenuationCurve::LogarithmicCutoff,
    ] {
        let g_near = curve.compute_gain(2.0, 2.0, 30.0);
        assert!((g_near - 1.0).abs() < 1e-4);
        let g_far = curve.compute_gain(30.0, 2.0, 30.0);
        assert_eq!(g_far, 0.0);

        let mut prev = 1.0_f32;
        for step in 2..=30 {
            let g = curve.compute_gain(step as f32, 2.0, 30.0);
            assert!(
                g <= prev + 1e-6,
                "curve must be monotonically non-increasing"
            );
            prev = g;
        }
    }

    // 超出 max_distance = 30.0m 触发纯 CPU 早剔除，不占用任何声部槽位。
    let culled = service
        .play(
            AudioPlayRequest::procedural(
                "far_explosion",
                AudioBus::WorldSfx,
                sample_patch("boom", 0.5),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(35.0, 0.0, 0.0),
                2.0,
                30.0,
                AttenuationCurve::InverseDistance,
            )),
            1,
        )
        .expect("culled spatial request should not error");
    assert_eq!(
        culled.rejection(),
        Some(AudioRejectionReason::CulledByDistance)
    );
    assert_eq!(service.telemetry().culled_by_distance, 1);
    assert_eq!(service.active_voices(), 0);
}

#[test]
fn mix_engine_sixteen_full_scale_voices_never_clip_above_minus_one_dbfs() {
    let mut mix = AudioMixEngine::new(44_100);
    for _ in 0..16 {
        mix.push_pcm(vec![1.0_f32; 2048], 44_100, 2);
    }
    // 连续触发 4 次高优先级抢占，检验无咔哒跳变与硬限幅。
    for _ in 0..4 {
        mix.push_pcm(vec![1.0_f32; 2048], 44_100, 5);
    }

    let mut out = vec![0.0_f32; 1024];
    mix.fill_interleaved(&mut out, 2);
    for &sample in &out {
        assert!(sample.is_finite());
        assert!(
            sample.abs() <= HARD_LIMITER_CEILING_LINEAR,
            "sample {sample} exceeded -1.0 dBFS ceiling"
        );
    }
    let left_channel: Vec<f32> = out.iter().step_by(2).copied().collect();
    for pair in left_channel.windows(2) {
        assert!(
            (pair[1] - pair[0]).abs() < 0.5,
            "adjacent sample jump {} indicates click artifact",
            (pair[1] - pair[0]).abs()
        );
    }
}

/// `AC-AUD-01`：同 `sim_tick` 注入 100 路 `WorldSfx` + `Ui` + `PlayerCritical`，断言高优总线零丢弃/零被抢占，
/// `WorldSfx` 冷却丢弃 `>= 90` 且多总线高压下各总线并发均严守 `max_polyphony`。
#[test]
fn ac_aud_01_four_bus_priority_anti_starvation_and_polyphony_isolation() {
    let mut service = AudioService::headless();

    // 预置 BgmAmbience、Ui 与 PlayerCritical 活跃声部。
    let bgm_out = service
        .play(
            AudioPlayRequest::bgm_file("stage_bgm", "assets/bgm/stage.ogg", Some(120.0)),
            5,
        )
        .expect("bgm play should succeed");
    assert!(bgm_out.handle().is_some());

    // 同 sim_tick 注入 100 路同 cue WorldSfx，随后立即注入 Ui 与 PlayerCritical。
    for _ in 0..100 {
        let _ = service
            .play(
                AudioPlayRequest::procedural(
                    "swarm_hit",
                    AudioBus::WorldSfx,
                    sample_patch("swarm", 0.5),
                ),
                5,
            )
            .expect("world sfx should not error");
    }

    let ui_out = service
        .play(
            AudioPlayRequest::procedural("ui_accept", AudioBus::Ui, sample_patch("accept", 1.0)),
            5,
        )
        .expect("ui play should succeed");
    let crit_out = service
        .play(
            AudioPlayRequest::procedural(
                "player_parry",
                AudioBus::PlayerCritical,
                sample_patch("parry", 1.0),
            ),
            5,
        )
        .expect("player critical play should succeed");

    assert!(ui_out.handle().is_some());
    assert!(crit_out.handle().is_some());
    assert_eq!(service.telemetry().played_on(AudioBus::Ui), 1);
    assert_eq!(service.telemetry().played_on(AudioBus::PlayerCritical), 1);
    assert_eq!(service.telemetry().stolen_voices, 0);
    assert!(service.telemetry().dropped_by_cooldown >= 90);
    assert!(
        service.telemetry().peak_voices_on(AudioBus::WorldSfx)
            <= service.bus_policy(AudioBus::WorldSfx).max_polyphony
    );

    // 进一步用 24 个不同 cue 饱和 WorldSfx（默认上限 16），验证仅在 WorldSfx 内抢占且不触碰其他 3 条总线。
    for idx in 0..24 {
        let req = AudioPlayRequest::procedural(
            format!("world_burst_{idx}"),
            AudioBus::WorldSfx,
            sample_patch("burst", 2.0),
        );
        let out = service
            .play(req, 6)
            .expect("distinct world sfx should play");
        assert!(out.handle().is_some());
    }

    assert_eq!(
        service.active_voices_on(AudioBus::WorldSfx),
        service.bus_policy(AudioBus::WorldSfx).max_polyphony
    );
    assert_eq!(service.active_voices_on(AudioBus::Ui), 1);
    assert_eq!(service.active_voices_on(AudioBus::PlayerCritical), 1);
    assert_eq!(service.active_voices_on(AudioBus::BgmAmbience), 1);
    assert!(service.telemetry().stolen_voices >= 8);
}

/// `AC-AUD-02`：4 语义总线 16 路满幅叠加 + 播放中段反相连续抢占，断言全流有限、`<= 0.891`（`-1.0 dBFS`）、
/// 抢占瞬间相邻采样跳变 `< 0.5` 且双跑波形逐比特确定性一致。
#[test]
fn ac_aud_02_four_bus_limiter_ceiling_clickless_steal_and_determinism() {
    fn render_four_bus_stress_stream() -> (Vec<f32>, f32, u64, usize) {
        let mut mix = AudioMixEngine::new(44_100);
        assert!((mix.ceiling_linear() - 0.891).abs() < 1e-6);

        // 4 条语义总线各推 4 路满幅信号，共 16 路占满并发槽位。
        for bus in AudioBus::ALL {
            for _ in 0..4 {
                mix.push_pcm_on_bus(bus, vec![1.0_f32; 4096], 44_100, 1.0);
            }
        }
        assert_eq!(mix.active_voice_count(), 16);

        let mut full_stream = Vec::with_capacity(2048);
        let mut chunk = vec![0.0_f32; 256];

        // 先渲染抢占前 256 采样，再在播放中段触发 6 次含反相满幅（-1.0）的高优总线连续抢占。
        mix.fill_interleaved(&mut chunk, 1);
        full_stream.extend_from_slice(&chunk);

        for step in 0..6 {
            let polarity = if step % 2 == 0 { -1.0_f32 } else { 1.0_f32 };
            let target_bus = if step % 2 == 0 {
                AudioBus::Ui
            } else {
                AudioBus::PlayerCritical
            };
            mix.push_pcm_on_bus(target_bus, vec![polarity; 4096], 44_100, 1.0);
            mix.fill_interleaved(&mut chunk, 1);
            full_stream.extend_from_slice(&chunk);
        }

        let peak = mix.peak_abs_sample();
        let stolen = mix.stolen_voice_count();
        let fading = mix.fading_voice_count();
        (full_stream, peak, stolen, fading)
    }

    let (stream_a, peak_a, stolen_a, fading_a) = render_four_bus_stress_stream();
    let (stream_b, peak_b, stolen_b, fading_b) = render_four_bus_stress_stream();

    // 确定性双跑逐比特一致。
    assert_eq!(stream_a.len(), stream_b.len());
    for (a, b) in stream_a.iter().zip(stream_b.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
    }
    assert_eq!(peak_a.to_bits(), peak_b.to_bits());
    assert_eq!(stolen_a, 6);
    assert_eq!(stolen_a, stolen_b);
    assert!(fading_a > 0);
    assert_eq!(fading_a, fading_b);

    // 硬限幅严格不超过 0.891（-1.0 dBFS），且包含抢占瞬间在内的全部相邻采样跳变 < 0.5。
    assert!(peak_a <= 0.891, "peak {peak_a} exceeded 0.891 ceiling");
    for &sample in &stream_a {
        assert!(sample.is_finite());
        assert!(
            sample.abs() <= 0.891,
            "sample {sample} exceeded strict -1.0 dBFS (0.891) ceiling"
        );
    }
    for (idx, pair) in stream_a.windows(2).enumerate() {
        let jump = (pair[1] - pair[0]).abs();
        assert!(
            jump < 0.5,
            "adjacent sample jump {jump} at sample {idx} exceeded click threshold 0.5"
        );
    }
}

/// `AC-AUD-03`：3D 空间衰减超距早剔除（满槽位下零抢占、零冷却表污染）与 PIE 退出零残留清理。
#[test]
fn ac_aud_03_spatial_early_culling_zero_slot_load_and_pie_zero_residue() {
    let mut service = AudioService::headless();
    service.set_listener(AudioListenerState {
        position: Vec3::ZERO,
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });

    // 1. 三类衰减曲线在 min=2.0m, max=30.0m 满足近场 1.0、远场 0.0、全程单调非增与末尾 10% 平滑归零。
    for curve in [
        AttenuationCurve::Linear,
        AttenuationCurve::InverseDistance,
        AttenuationCurve::LogarithmicCutoff,
    ] {
        for near_d in [0.0_f32, 1.0, 2.0] {
            let g = curve.compute_gain(near_d, 2.0, 30.0);
            assert!((g - 1.0).abs() < 1e-4);
        }
        for far_d in [30.0_f32, 30.1, 80.0] {
            assert_eq!(curve.compute_gain(far_d, 2.0, 30.0), 0.0);
            let params = SpatialAudioParams::new(Vec3::new(far_d, 0.0, 0.0), 2.0, 30.0, curve);
            assert!(!params.is_within_range(Vec3::ZERO));
            assert!(params.evaluate_gain(Vec3::ZERO).is_none());
        }

        let mut prev = 1.0_f32;
        for step in 4..=60 {
            let d = step as f32 * 0.5;
            let g = curve.compute_gain(d, 2.0, 30.0);
            assert!(g <= prev + 1e-6);
            prev = g;
        }
    }

    // 2. 占满 WorldSfx 全部 16 个槽位后注入 20 路超距 3D 音效，验证调度层即刻早剔除：
    // 不占槽位、不触发抢占、不污染冷却表（同 cue 近场音效同 tick 仍可正常播放）。
    let max_world = service.bus_policy(AudioBus::WorldSfx).max_polyphony;
    for idx in 0..max_world {
        let out = service
            .play(
                AudioPlayRequest::procedural(
                    format!("occupied_{idx}"),
                    AudioBus::WorldSfx,
                    sample_patch("occ", 3.0),
                ),
                10,
            )
            .expect("occupying voice should succeed");
        assert!(out.handle().is_some());
    }
    let cooldowns_before_cull = service.cooldown_entry_count();
    let stolen_before_cull = service.telemetry().stolen_voices;

    for _ in 0..20 {
        let out = service
            .play(
                AudioPlayRequest::procedural(
                    "distant_artillery",
                    AudioBus::WorldSfx,
                    sample_patch("artillery", 1.0),
                )
                .with_spatial(SpatialAudioParams::new(
                    Vec3::new(45.0, 0.0, 0.0),
                    2.0,
                    30.0,
                    AttenuationCurve::LogarithmicCutoff,
                )),
                10,
            )
            .expect("culled sound should not error");
        assert_eq!(
            out.rejection(),
            Some(AudioRejectionReason::CulledByDistance)
        );
    }

    assert_eq!(service.telemetry().culled_by_distance, 20);
    assert_eq!(service.telemetry().stolen_voices, stolen_before_cull);
    assert_eq!(service.cooldown_entry_count(), cooldowns_before_cull);
    assert_eq!(service.active_voices_on(AudioBus::WorldSfx), max_world);

    // 同一 tick 的同 cue 近场音效不受超距早剔除冷却影响，可立即播放。
    let near_same_cue = service
        .play(
            AudioPlayRequest::procedural(
                "distant_artillery",
                AudioBus::WorldSfx,
                sample_patch("artillery", 1.0),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(1.5, 0.0, 0.0),
                2.0,
                30.0,
                AttenuationCurve::LogarithmicCutoff,
            )),
            10,
        )
        .expect("in-range sound should succeed");
    assert!(near_same_cue.handle().is_some());

    // 3. PIE 零残留清理与快照无损回滚验证。
    service.stop_all();
    assert!(service.is_pie_clean());
    let pre_pie_snapshot = service.capture_pie_snapshot();

    // 模拟 PIE 运行期间修改音量、听众位姿并产生声部、冷却表与幂等事件键。
    service.set_master_volume(0.35);
    service.set_listener(AudioListenerState {
        position: Vec3::new(12.0, 4.0, -8.0),
        forward: Vec3::X,
        up: Vec3::Y,
    });
    let _ = service
        .consume_command_event(AudioCommandEvent::play(
            20,
            1,
            AudioPlayRequest::procedural(
                "pie_explosion",
                AudioBus::PlayerCritical,
                sample_patch("pie_boom", 5.0),
            ),
        ))
        .expect("pie command event should succeed");
    assert_eq!(service.active_voices(), 1);
    assert!(service.cooldown_entry_count() > 0);
    assert!(service.processed_event_key_count() > 0);
    assert!(!service.is_pie_clean());

    let stop_count_before_exit = service.telemetry().stop_all_count;
    service.restore_pie_snapshot(&pre_pie_snapshot);

    // 断言退出后 stop_all_count 递增、全表归零、下一 tick 零活跃声部、编辑态参数原样还原。
    assert_eq!(
        service.telemetry().stop_all_count,
        stop_count_before_exit + 1
    );
    assert_eq!(service.active_voices(), 0);
    assert_eq!(service.cooldown_entry_count(), 0);
    assert_eq!(service.processed_event_key_count(), 0);
    assert!(service.played_records().is_empty());
    assert!(service.is_pie_clean());
    assert_eq!(service.mixer(), &pre_pie_snapshot.mixer);
    assert_eq!(service.listener(), pre_pie_snapshot.listener);

    service.advance_sim_tick(21);
    assert_eq!(service.active_voices(), 0);

    // 独立 clear_cooldowns 接口也可在不停止活跃声部的前提下清零冷却表。
    let _ = service
        .play(
            AudioPlayRequest::procedural(
                "cooldown_probe",
                AudioBus::WorldSfx,
                sample_patch("probe", 1.0),
            ),
            22,
        )
        .expect("probe play should succeed");
    assert_eq!(service.cooldown_entry_count(), 1);
    service.clear_cooldowns();
    assert_eq!(service.cooldown_entry_count(), 0);
    assert_eq!(service.active_voices(), 1);
}

#[cfg(feature = "audio-output")]
#[test]
fn kira_mock_backend_routes_synth_patch_and_supports_stop_all() {
    let config = AudioServiceConfig::default().with_driver(AudioDriver::KiraMock);
    let mut service = AudioService::new(config);
    assert_eq!(service.backend_kind(), AudioBackendKind::KiraMock);

    let out = service
        .play_synth_patch(
            "kira_synth_chime",
            AudioBus::Ui,
            sample_patch("chime", 0.25),
            1,
        )
        .expect("kira mock backend should play synthesized static sound data");
    assert!(out.handle().is_some());
    assert_eq!(service.active_voices(), 1);

    service.stop_all();
    assert_eq!(service.active_voices(), 0);
    assert_eq!(service.cooldown_entry_count(), 0);
    assert!(service.is_pie_clean());
    assert_eq!(service.telemetry().stop_all_count, 1);
}
