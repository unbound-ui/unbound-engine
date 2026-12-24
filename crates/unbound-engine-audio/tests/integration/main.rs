//! `unbound-engine-audio` 纯 CPU 无头集成测试：覆盖 `AudioService`、防爆音护栏、3D 衰减、占位合成器路由、PIE 清场与 `kira 0.12.x` 混音图。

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
        let req = AudioPlayRequest::procedural(
            "hit_metal",
            AudioBus::WorldSfx,
            sample_patch("hit", 0.2),
        );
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
    assert_eq!(still_cooled.rejection(), Some(AudioRejectionReason::Cooldown));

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
        pitches_a.push(
            out_a
                .handle()
                .expect("handle a")
                .effective_pitch
                .to_bits(),
        );
        pitches_b.push(
            out_b
                .handle()
                .expect("handle b")
                .effective_pitch
                .to_bits(),
        );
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
            ctx.events.send(AudioCommandEvent::play(tick, 0, req.clone()));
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
            assert!(g <= prev + 1e-6, "curve must be monotonically non-increasing");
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
            sample.abs() <= HARD_LIMITER_CEILING_LINEAR + 1e-4,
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
    assert_eq!(service.telemetry().stop_all_count, 1);
}
