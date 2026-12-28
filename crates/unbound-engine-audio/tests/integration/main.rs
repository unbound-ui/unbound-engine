mod acoustic_portal;
mod ambient_zone_crossfader;
mod audio_footstep_surface_material_router;
mod audio_lowpass_occlusion_filter_planner_tests;
mod audio_reverb_zone_blend_router;
mod audio_voice_stealing_priority_arbiter_tests;
mod combat_mix_intensity_governor_tests;
mod dialogue_priority_queue;
mod doppler_emitter;
mod dsp_biquad_chain;
mod dynamic_music_director;
mod e2_mixer_snapshot;
mod e3_spatial_mixer_presets;
mod e4_timemachine_concurrency_doppler;
mod footstep_surface_synth;
mod perf05_zero_alloc;
mod perf_zero_alloc_and_determinism;
mod reverb_impulse_tail_budgeter_tests;
mod sound_attenuation_cone_eval;
mod sound_propagation_delay_queue_integration;
mod sound_trigger_throttle_gate;
mod w5_dsp_and_snapshots;
mod w5_reverb_and_occlusion;
mod w5_spatial_doppler_groups;
mod wf2_sound_bank_quantizer;
mod wf2_voice_arbiter_spatial_solver;

use std::alloc::{GlobalAlloc, Layout, System as SystemAlloc};
use std::cell::Cell;

struct ThreadCountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static THREAD_ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for ThreadCountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
            }
        });
        unsafe { SystemAlloc.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { SystemAlloc.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
            }
        });
        unsafe { SystemAlloc.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
            }
        });
        unsafe { SystemAlloc.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: ThreadCountingAllocator = ThreadCountingAllocator;

pub(crate) fn measure_thread_allocations<F: FnOnce()>(f: F) -> usize {
    THREAD_ALLOCATIONS.with(|count| count.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    THREAD_ALLOCATIONS.with(Cell::get)
}

use unbound_engine_audio::{
    AttenuationCurve, AudioBackendKind, AudioBus, AudioBusPolicy, AudioCommand, AudioCommandEvent,
    AudioDriver, AudioError, AudioListenerState, AudioMixEngine, AudioObstacleSample,
    AudioOcclusionParams, AudioPlayOutcome, AudioPlayRequest, AudioPlugin, AudioRejectionReason,
    AudioRouting, AudioService, AudioServiceConfig, AudioSource, DEFAULT_OCCLUDED_LPF_CUTOFF_HZ,
    DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, Envelope, HARD_LIMITER_CEILING_LINEAR, LoopConfig,
    MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ, MasterDynamicsConfig, OcclusionSmoother,
    ReverbPresetParams, ReverbZone, ReverbZoneShape, ReverbZoneSmoother, SfxPatch, SfxVoiceSpec,
    SpatialAudioParams, Waveform, aggregate_obstacles, evaluate_multi_listener_spatial_gain,
    evaluate_reverb_zones, evaluate_spatial_gain,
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

    let _ = service
        .play(
            AudioPlayRequest::procedural("ui_open", AudioBus::Ui, sample_patch("ui_open", 2.0)),
            1,
        )
        .expect("ui play should succeed");
    assert_eq!(service.active_voices_on(AudioBus::Ui), 1);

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

    let short_sfx = AudioPlayRequest::sfx_file("footstep", "assets/sfx/step.wav", Some(0.45));
    let short_out = service
        .play(short_sfx, 1)
        .expect("short wav sfx should route to static");
    assert_eq!(
        short_out.handle().expect("short handle").routing,
        AudioRouting::StaticSound
    );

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

    let invalid_loop =
        AudioPlayRequest::bgm_file("theme_mp3", "assets/bgm/bad_loop.mp3", Some(60.0));
    let err = service
        .play(invalid_loop, 3)
        .expect_err("mp3 seamless loop must be rejected");
    assert_eq!(err, AudioError::UnsupportedLoopFormat { format: "mp3" });
    assert_eq!(service.telemetry().unsupported_loop_format_count, 1);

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

    let service_mut = app
        .resources_mut()
        .get_mut::<AudioService>()
        .expect("AudioService resource must be mutable");
    service_mut.stop_all();
    assert_eq!(service_mut.active_voices(), 0);
    assert_eq!(service_mut.telemetry().stop_all_count, 1);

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

#[test]
fn ac_aud_01_four_bus_priority_anti_starvation_and_polyphony_isolation() {
    let mut service = AudioService::headless();

    let bgm_out = service
        .play(
            AudioPlayRequest::bgm_file("stage_bgm", "assets/bgm/stage.ogg", Some(120.0)),
            5,
        )
        .expect("bgm play should succeed");
    assert!(bgm_out.handle().is_some());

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

#[test]
fn ac_aud_02_four_bus_limiter_ceiling_clickless_steal_and_determinism() {
    fn render_four_bus_stress_stream() -> (Vec<f32>, f32, u64, usize) {
        let mut mix = AudioMixEngine::new(44_100);
        assert!((mix.ceiling_linear() - 0.891).abs() < 1e-6);

        for bus in AudioBus::ALL {
            for _ in 0..4 {
                mix.push_pcm_on_bus(bus, vec![1.0_f32; 4096], 44_100, 1.0);
            }
        }
        assert_eq!(mix.active_voice_count(), 16);

        let mut full_stream = Vec::with_capacity(2048);
        let mut chunk = vec![0.0_f32; 256];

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

    assert_eq!(stream_a.len(), stream_b.len());
    for (a, b) in stream_a.iter().zip(stream_b.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
    }
    assert_eq!(peak_a.to_bits(), peak_b.to_bits());
    assert_eq!(stolen_a, 6);
    assert_eq!(stolen_a, stolen_b);
    assert!(fading_a > 0);
    assert_eq!(fading_a, fading_b);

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

#[test]
fn ac_aud_03_spatial_early_culling_zero_slot_load_and_pie_zero_residue() {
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

    service.stop_all();
    assert!(service.is_pie_clean());
    let pre_pie_snapshot = service.capture_pie_snapshot();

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
    assert_eq!(service.backend_init_error(), None);
}

#[cfg(feature = "audio-output")]
#[test]
fn output_handle_mock_accepts_synthesized_pcm_end_to_end() {
    let handle = unbound_engine_audio::AudioOutputHandle::try_open_mock();
    assert!(handle.is_active());
    assert_eq!(
        handle.device_sample_rate_hz(),
        Some(unbound_engine_audio::DEFAULT_SAMPLE_RATE_HZ)
    );
    assert_eq!(handle.last_init_error(), None);

    let synth =
        unbound_engine_audio::ProceduralSynth::new(unbound_engine_audio::DEFAULT_SAMPLE_RATE_HZ);
    let pcm = synth.render_patch(&sample_patch("ui_confirm", 0.12), 0.8);
    assert!(!pcm.is_empty());

    handle.push_pcm(pcm, synth.sample_rate_hz(), 3);
    assert_eq!(handle.pushed_voice_count(), 1);
}

#[cfg(not(feature = "audio-output"))]
#[test]
fn audio_service_kira_mock_reports_init_error_when_audio_output_disabled() {
    let mut cfg = AudioServiceConfig::headless();
    cfg.driver = unbound_engine_audio::AudioDriver::KiraMock;
    let service = AudioService::new(cfg);
    assert!(service.is_null_backend());
    assert!(
        service
            .backend_init_error()
            .is_some_and(|msg| !msg.trim().is_empty()),
        "AudioService must record backend_init_error when KiraMock degrades to Null"
    );
}

#[test]
fn occlusion_curve_monotonicity_lpf_mapping_and_invalid_input_clamping() {
    let spatial = SpatialAudioParams::new(
        Vec3::new(6.0, 0.0, 0.0),
        2.0,
        30.0,
        AttenuationCurve::InverseDistance,
    );
    let listener = Vec3::ZERO;

    let mut prev_gain = 1.0_f32;
    let mut prev_lpf = MAX_LPF_CUTOFF_HZ;
    for step in 0..=100 {
        let factor = step as f32 / 100.0;
        let occ = AudioOcclusionParams::with_factor(factor);
        let eval = evaluate_spatial_gain(&spatial, listener, Some(occ))
            .expect("in-range occluded source should evaluate cleanly");

        assert!(eval.distance_gain.is_finite() && (0.0..=1.0).contains(&eval.distance_gain));
        assert!(eval.occlusion_gain.is_finite() && (0.0..=1.0).contains(&eval.occlusion_gain));
        assert!(eval.combined_gain.is_finite() && (0.0..=1.0).contains(&eval.combined_gain));
        assert!(eval.suggested_lpf_cutoff_hz.is_finite());
        assert!((MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&eval.suggested_lpf_cutoff_hz));
        assert!(
            eval.occlusion_gain <= prev_gain + 1e-6,
            "occlusion gain must be monotonically non-increasing at factor {factor}"
        );
        assert!(
            eval.suggested_lpf_cutoff_hz <= prev_lpf + 1e-3,
            "suggested LPF cutoff must be monotonically non-increasing at factor {factor}"
        );
        prev_gain = eval.occlusion_gain;
        prev_lpf = eval.suggested_lpf_cutoff_hz;
    }

    let clear_eval = evaluate_spatial_gain(
        &spatial,
        listener,
        Some(AudioOcclusionParams::with_factor(0.0)),
    )
    .expect("unoccluded evaluation should succeed");
    assert!((clear_eval.occlusion_gain - 1.0).abs() < 1e-6);
    assert!((clear_eval.suggested_lpf_cutoff_hz - DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ).abs() < 1e-2);

    let full_eval = evaluate_spatial_gain(
        &spatial,
        listener,
        Some(AudioOcclusionParams::with_factor(1.0)),
    )
    .expect("full occlusion with default min_gain_scale should remain audible");
    assert!((full_eval.occlusion_gain - 0.2).abs() < 1e-6);
    assert!((full_eval.suggested_lpf_cutoff_hz - DEFAULT_OCCLUDED_LPF_CUTOFF_HZ).abs() < 1e-2);

    let nan_occ = AudioOcclusionParams {
        occlusion: f32::NAN,
        min_gain_scale: f32::NAN,
        unoccluded_lpf_hz: f32::NAN,
        occluded_lpf_hz: f32::NAN,
        curve_exponent: f32::NAN,
    };
    let nan_eval = evaluate_spatial_gain(&spatial, listener, Some(nan_occ))
        .expect("NaN occlusion fields should fall back to safe finite defaults");
    assert_eq!(nan_eval.occlusion_factor, 0.0);
    assert!((nan_eval.occlusion_gain - 1.0).abs() < 1e-6);
    assert!((nan_eval.suggested_lpf_cutoff_hz - DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ).abs() < 1e-2);

    let inf_occ = AudioOcclusionParams {
        occlusion: f32::INFINITY,
        min_gain_scale: 2.5,
        unoccluded_lpf_hz: 500.0,
        occluded_lpf_hz: 5_000.0,
        curve_exponent: -3.0,
    };
    let inf_clean = inf_occ.sanitized();
    assert_eq!(inf_clean.occlusion, 1.0);
    assert_eq!(inf_clean.min_gain_scale, 1.0);
    assert_eq!(inf_clean.unoccluded_lpf_hz, 500.0);
    assert_eq!(inf_clean.occluded_lpf_hz, 500.0);
    assert_eq!(inf_clean.curve_exponent, 1.5);

    let neg_inf_occ = AudioOcclusionParams::with_factor(f32::NEG_INFINITY).sanitized();
    assert_eq!(neg_inf_occ.occlusion, 0.0);

    let silent_occ = AudioOcclusionParams {
        occlusion: 1.0,
        min_gain_scale: 0.0,
        ..AudioOcclusionParams::clear()
    };
    assert!(evaluate_spatial_gain(&spatial, listener, Some(silent_occ)).is_none());

    let nan_spatial = SpatialAudioParams::new(
        Vec3::new(f32::NAN, 0.0, 0.0),
        2.0,
        30.0,
        AttenuationCurve::Linear,
    );
    let nan_spatial_eval = evaluate_spatial_gain(
        &nan_spatial,
        listener,
        Some(AudioOcclusionParams::with_factor(0.5)),
    );
    assert!(nan_spatial_eval.is_none());

    let mut service = AudioService::headless();
    let req = AudioPlayRequest::procedural(
        "occluded_machinery",
        AudioBus::WorldSfx,
        sample_patch("machine", 2.0),
    )
    .with_spatial(spatial)
    .with_occlusion(AudioOcclusionParams::with_factor(0.65));

    let handle = service
        .play(req, 1)
        .expect("occluded play should succeed")
        .handle()
        .expect("occluded play should produce a handle");
    assert!((handle.occlusion_factor - 0.65).abs() < 1e-6);
    assert!(handle.suggested_lpf_cutoff_hz < DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ);
    assert_eq!(service.active_occlusion_count(), 1);
    assert_eq!(service.telemetry().occluded_play_count, 1);
    assert_eq!(service.telemetry().last_occlusion_milli, Some(650));
    assert!(service.telemetry().last_lpf_cutoff_hz.is_some());

    let updated = service
        .set_voice_occlusion(handle.voice_id, AudioOcclusionParams::with_factor(0.95))
        .expect("active voice occlusion update should succeed");
    assert!((updated.occlusion_factor - 0.95).abs() < 1e-6);
    assert!(updated.suggested_lpf_cutoff_hz < handle.suggested_lpf_cutoff_hz);
    assert_eq!(service.telemetry().last_occlusion_milli, Some(950));
}

#[test]
fn burst_256_voices_limiter_ceiling_priority_protection_and_cross_frame_stability() {
    let mut service = AudioService::headless();
    let mut total_submitted = 0usize;

    for idx in 0..4 {
        let out = service
            .play(
                AudioPlayRequest::procedural(
                    format!("bgm_layer_{idx}"),
                    AudioBus::BgmAmbience,
                    sample_patch("bgm", 4.0),
                ),
                10,
            )
            .expect("bgm burst play should succeed");
        assert!(out.handle().is_some());
        total_submitted += 1;
    }

    for idx in 0..4 {
        let out = service
            .play(
                AudioPlayRequest::procedural(
                    format!("ui_burst_{idx}"),
                    AudioBus::Ui,
                    sample_patch("ui", 3.0),
                ),
                10,
            )
            .expect("ui burst play should succeed");
        assert!(out.handle().is_some());
        total_submitted += 1;
    }

    for idx in 0..8 {
        let out = service
            .play(
                AudioPlayRequest::procedural(
                    format!("player_crit_{idx}"),
                    AudioBus::PlayerCritical,
                    sample_patch("crit", 3.0),
                ),
                10,
            )
            .expect("player critical burst play should succeed");
        assert!(out.handle().is_some());
        total_submitted += 1;
    }

    for idx in 0..240 {
        let factor = match idx % 8 {
            0 => f32::NAN,
            1 => f32::INFINITY,
            2 => -0.25,
            _ => (idx % 11) as f32 / 10.0,
        };
        let req = AudioPlayRequest::procedural(
            format!("world_burst_{idx}"),
            AudioBus::WorldSfx,
            sample_patch("world", 2.0),
        )
        .with_spatial(SpatialAudioParams::new(
            Vec3::new((idx % 18) as f32 + 1.0, 0.0, 0.0),
            1.0,
            30.0,
            AttenuationCurve::InverseDistance,
        ))
        .with_occlusion(AudioOcclusionParams::with_factor(factor));
        let _ = service
            .play(req, 10)
            .expect("world burst play should not error");
        total_submitted += 1;
    }
    assert_eq!(total_submitted, 256);

    assert_eq!(service.active_voices_on(AudioBus::Ui), 4);
    assert_eq!(service.active_voices_on(AudioBus::PlayerCritical), 8);
    assert_eq!(service.telemetry().played_on(AudioBus::Ui), 4);
    assert_eq!(service.telemetry().played_on(AudioBus::PlayerCritical), 8);
    assert_eq!(service.telemetry().stolen_on(AudioBus::Ui), 0);
    assert_eq!(service.telemetry().stolen_on(AudioBus::PlayerCritical), 0);
    assert_eq!(
        service.active_voices_on(AudioBus::WorldSfx),
        service.bus_policy(AudioBus::WorldSfx).max_polyphony
    );
    assert!(service.telemetry().stolen_on(AudioBus::WorldSfx) > 0);
    assert!(
        service.active_occlusion_count() <= service.active_voices(),
        "occlusion tracking must never outlive active voices after stealing"
    );

    for record in service.played_records() {
        assert!(record.effective_gain.is_finite() && record.effective_gain > 0.0);
        assert!(record.effective_gain <= 1.0);
        assert!(record.effective_pitch.is_finite() && record.effective_pitch >= 0.25);
        assert!(record.occlusion_factor.is_finite());
        assert!((0.0..=1.0).contains(&record.occlusion_factor));
        assert!(record.suggested_lpf_cutoff_hz.is_finite());
        assert!((MIN_LPF_CUTOFF_HZ..=MAX_LPF_CUTOFF_HZ).contains(&record.suggested_lpf_cutoff_hz));
    }

    fn run_256_burst_mix() -> (Vec<f32>, f32, u64, usize) {
        let mut mix = AudioMixEngine::new(44_100);

        for _ in 0..4 {
            mix.push_pcm_on_bus(AudioBus::Ui, vec![1.0_f32; 8192], 44_100, 1.0);
        }
        for _ in 0..4 {
            mix.push_pcm_on_bus(AudioBus::PlayerCritical, vec![1.0_f32; 8192], 44_100, 1.0);
        }
        for _ in 0..2 {
            mix.push_pcm_on_bus(AudioBus::BgmAmbience, vec![0.9_f32; 8192], 44_100, 1.0);
        }
        for idx in 0..246 {
            let occ = AudioOcclusionParams::with_factor((idx % 10) as f32 / 10.0);
            let gain = occ.evaluate_gain_scale();
            let polarity = if idx % 2 == 0 { 1.0_f32 } else { -1.0_f32 };
            mix.push_pcm_on_bus(AudioBus::WorldSfx, vec![polarity; 8192], 44_100, gain);
        }

        let mut output = Vec::with_capacity(4096);
        let mut frame_buf = vec![0.0_f32; 512];
        for frame in 0..8 {
            if frame > 0 {
                let polarity = if frame % 2 == 0 { 1.0_f32 } else { -1.0_f32 };
                for _ in 0..8 {
                    mix.push_pcm_on_bus(AudioBus::WorldSfx, vec![polarity; 4096], 44_100, 1.0);
                }
            }
            mix.fill_interleaved(&mut frame_buf, 1);
            output.extend_from_slice(&frame_buf);
        }

        let min_prio = AudioBus::PlayerCritical.priority();
        let protected = mix.active_voices_with_priority_at_least(min_prio);
        (
            output,
            mix.peak_abs_sample(),
            mix.stolen_voice_count(),
            protected,
        )
    }

    let (stream_a, peak_a, stolen_a, protected_a) = run_256_burst_mix();
    let (stream_b, peak_b, stolen_b, protected_b) = run_256_burst_mix();

    assert_eq!(stream_a.len(), stream_b.len());
    for (a, b) in stream_a.iter().zip(stream_b.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
    }
    assert_eq!(peak_a.to_bits(), peak_b.to_bits());
    assert_eq!(stolen_a, stolen_b);
    assert!(stolen_a >= 240);
    assert_eq!(protected_a, 8);
    assert_eq!(protected_b, 8);
    assert!(
        peak_a.is_finite() && peak_a <= HARD_LIMITER_CEILING_LINEAR,
        "256-voice burst peak {peak_a} exceeded -1.0 dBFS ceiling"
    );

    for &sample in &stream_a {
        assert!(sample.is_finite());
        assert!(sample.abs() <= HARD_LIMITER_CEILING_LINEAR);
    }
    for (idx, pair) in stream_a.windows(2).enumerate() {
        let jump = (pair[1] - pair[0]).abs();
        assert!(
            jump < 0.5,
            "cross-frame fade preemption produced click jump {jump} at sample {idx}"
        );
    }
}

#[test]
fn pie_exit_clears_all_active_voices_and_occlusion_state_after_256_burst() {
    let mut service = AudioService::headless();
    let snapshot = service.capture_pie_snapshot();

    service.set_master_volume(0.45);
    service.set_listener(AudioListenerState {
        position: Vec3::new(3.0, 1.5, -4.0),
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });

    let mut last_world_voice_id = None;
    for seq in 0..256_u32 {
        let (bus, cue) = if seq < 4 {
            (AudioBus::Ui, format!("pie_ui_{seq}"))
        } else if seq < 12 {
            (AudioBus::PlayerCritical, format!("pie_crit_{seq}"))
        } else {
            (AudioBus::WorldSfx, format!("pie_world_{seq}"))
        };
        let mut req = AudioPlayRequest::procedural(cue, bus, sample_patch("pie", 4.0));
        if bus == AudioBus::WorldSfx {
            req = req
                .with_spatial(SpatialAudioParams::new(
                    Vec3::new(5.0, 1.5, -4.0),
                    1.0,
                    25.0,
                    AttenuationCurve::Linear,
                ))
                .with_occlusion(AudioOcclusionParams::with_factor(0.7));
        }
        if let Some(outcome) = service
            .consume_command_event(AudioCommandEvent::play(30, seq, req))
            .expect("pie burst event should succeed")
            && bus == AudioBus::WorldSfx
            && let Some(handle) = outcome.handle()
        {
            last_world_voice_id = Some(handle.voice_id);
        }
    }

    if let Some(voice_id) = last_world_voice_id {
        let _ = service
            .consume_command_event(AudioCommandEvent {
                sim_tick: 31,
                event_seq: 0,
                command: AudioCommand::SetVoiceOcclusion {
                    voice_id,
                    occlusion: AudioOcclusionParams::with_factor(0.9),
                },
            })
            .expect("voice occlusion command should succeed");
    }

    assert!(service.active_voices() > 0);
    assert!(service.active_occlusion_count() > 0);
    assert!(service.telemetry().last_occlusion_milli.is_some());
    assert!(service.telemetry().last_lpf_cutoff_hz.is_some());
    assert!(!service.is_pie_clean());

    service.restore_pie_snapshot(&snapshot);

    assert_eq!(service.active_voices(), 0);
    assert_eq!(service.active_occlusion_count(), 0);
    assert_eq!(service.cooldown_entry_count(), 0);
    assert_eq!(service.processed_event_key_count(), 0);
    assert!(service.played_records().is_empty());
    assert!(service.telemetry().last_occlusion_milli.is_none());
    assert!(service.telemetry().last_lpf_cutoff_hz.is_none());
    assert!(service.is_pie_clean());
    assert_eq!(service.mixer(), &snapshot.mixer);
    assert_eq!(service.listener(), snapshot.listener);
}
#[test]
fn ac_aud_01_world_sfx_flood_cooldown_and_high_priority_bus_isolation() {
    let mut service = AudioService::headless();

    for idx in 0..2 {
        let ui = service
            .play(
                AudioPlayRequest::procedural(
                    format!("ui_pre_{idx}"),
                    AudioBus::Ui,
                    sample_patch("ui_pre", 3.0),
                ),
                10,
            )
            .expect("pre-flood ui voice should succeed");
        assert!(ui.handle().is_some());
    }
    for idx in 0..3 {
        let crit = service
            .play(
                AudioPlayRequest::procedural(
                    format!("crit_pre_{idx}"),
                    AudioBus::PlayerCritical,
                    sample_patch("crit_pre", 3.0),
                ),
                10,
            )
            .expect("pre-flood player critical voice should succeed");
        assert!(crit.handle().is_some());
    }
    let bgm = service
        .play(
            AudioPlayRequest::bgm_file("stage_loop", "assets/bgm/arena.ogg", Some(90.0)),
            10,
        )
        .expect("pre-flood bgm voice should succeed");
    assert!(bgm.handle().is_some());

    for idx in 0..100 {
        let cue = if idx < 60 {
            String::from("shared_impact")
        } else {
            format!("world_flood_{idx}")
        };
        let _ = service
            .play(
                AudioPlayRequest::procedural(cue, AudioBus::WorldSfx, sample_patch("flood", 2.0)),
                10,
            )
            .expect("world sfx flood should never error");
    }

    let ui_after = service
        .play(
            AudioPlayRequest::procedural("shared_impact", AudioBus::Ui, sample_patch("ui", 1.0)),
            10,
        )
        .expect("ui voice after world flood should succeed");
    let crit_after = service
        .play(
            AudioPlayRequest::procedural(
                "shared_impact",
                AudioBus::PlayerCritical,
                sample_patch("crit", 1.0),
            ),
            10,
        )
        .expect("player critical voice after world flood should succeed");

    assert!(ui_after.handle().is_some());
    assert!(crit_after.handle().is_some());
    assert_eq!(service.active_voices_on(AudioBus::Ui), 3);
    assert_eq!(service.active_voices_on(AudioBus::PlayerCritical), 4);
    assert_eq!(service.active_voices_on(AudioBus::BgmAmbience), 1);
    assert_eq!(service.telemetry().stolen_on(AudioBus::Ui), 0);
    assert_eq!(service.telemetry().stolen_on(AudioBus::PlayerCritical), 0);
    assert_eq!(service.telemetry().stolen_on(AudioBus::BgmAmbience), 0);
    assert!(service.telemetry().dropped_by_cooldown >= 59);
    assert!(service.telemetry().stolen_on(AudioBus::WorldSfx) >= 25);
    assert_eq!(
        service.active_voices_on(AudioBus::WorldSfx),
        service.bus_policy(AudioBus::WorldSfx).max_polyphony
    );
}

#[test]
fn ac_aud_02_sixteen_full_scale_preemption_limiter_and_nan_pcm_sanitization() {
    fn render_hardened_mix() -> (Vec<f32>, f32, u64, u64, u64) {
        let malformed_dynamics = MasterDynamicsConfig {
            compressor_threshold_db: f32::NAN,
            compressor_ratio: f32::INFINITY,
            compressor_attack_ms: f32::INFINITY,
            compressor_release_ms: f32::NAN,
            compressor_makeup_gain_db: f32::NAN,
            hard_limiter_ceiling_dbfs: f32::NAN,
        };
        let mut mix = AudioMixEngine::with_dynamics(44_100, malformed_dynamics);
        assert!(mix.ceiling_linear() <= 0.8913);

        mix.push_pcm_on_bus(AudioBus::WorldSfx, vec![1.0; 256], 44_100, f32::NAN);
        mix.push_pcm_on_bus(AudioBus::WorldSfx, vec![1.0; 256], 44_100, f32::INFINITY);
        mix.push_pcm_on_bus(
            AudioBus::WorldSfx,
            vec![1.0; 256],
            44_100,
            f32::NEG_INFINITY,
        );
        assert_eq!(mix.active_voice_count(), 0);

        for idx in 0..16 {
            let mut pcm = vec![1.0_f32; 4096];
            if idx == 0 {
                pcm[16] = f32::NAN;
                pcm[32] = f32::INFINITY;
                pcm[48] = f32::NEG_INFINITY;
            }
            let bus = match idx % 4 {
                0 => AudioBus::BgmAmbience,
                1 => AudioBus::WorldSfx,
                2 => AudioBus::PlayerCritical,
                _ => AudioBus::Ui,
            };
            mix.push_pcm_on_bus(bus, pcm, 44_100, 1.0);
        }
        assert_eq!(mix.active_voice_count(), 16);

        let mut stream = Vec::with_capacity(2048);
        let mut chunk = vec![0.0_f32; 256];
        mix.fill_interleaved(&mut chunk, 1);
        stream.extend_from_slice(&chunk);

        for step in 0..6 {
            let polarity = if step % 2 == 0 { -1.0_f32 } else { 1.0_f32 };
            let bus = if step % 2 == 0 {
                AudioBus::Ui
            } else {
                AudioBus::PlayerCritical
            };
            mix.push_pcm_on_bus(bus, vec![polarity; 4096], 44_100, 1.0);
            mix.fill_interleaved(&mut chunk, 1);
            stream.extend_from_slice(&chunk);
        }

        (
            stream,
            mix.peak_abs_sample(),
            mix.stolen_voice_count(),
            mix.sanitized_input_count(),
            mix.sanitized_sample_count(),
        )
    }

    let (stream_a, peak_a, stolen_a, sanitized_in_a, sanitized_samples_a) = render_hardened_mix();
    let (stream_b, peak_b, stolen_b, sanitized_in_b, sanitized_samples_b) = render_hardened_mix();

    assert_eq!(stream_a.len(), stream_b.len());
    for (a, b) in stream_a.iter().zip(stream_b.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
    }
    assert_eq!(peak_a.to_bits(), peak_b.to_bits());
    assert_eq!(stolen_a, stolen_b);
    assert_eq!(sanitized_in_a, sanitized_in_b);
    assert_eq!(sanitized_samples_a, sanitized_samples_b);

    assert_eq!(stolen_a, 6);
    assert_eq!(sanitized_samples_a, 3);
    assert!(sanitized_in_a >= 4);
    assert!(peak_a.is_finite() && peak_a <= 0.8913);
    assert!(peak_a <= HARD_LIMITER_CEILING_LINEAR);

    for &sample in &stream_a {
        assert!(sample.is_finite());
        assert!(
            sample.abs() <= 0.8913 && sample.abs() <= HARD_LIMITER_CEILING_LINEAR,
            "sample {sample} exceeded -1.0 dBFS ceiling"
        );
    }
    for (idx, pair) in stream_a.windows(2).enumerate() {
        let jump = (pair[1] - pair[0]).abs();
        assert!(
            jump < 0.5,
            "adjacent sample jump {jump} at index {idx} indicates click artifact"
        );
    }
}

#[test]
fn ac_aud_03_attenuation_curves_monotonicity_and_malformed_input_sanitization() {
    for curve in [
        AttenuationCurve::Linear,
        AttenuationCurve::InverseDistance,
        AttenuationCurve::LogarithmicCutoff,
    ] {
        assert!((curve.compute_gain(0.0, 2.0, 30.0) - 1.0).abs() < 1e-6);
        assert!((curve.compute_gain(2.0, 2.0, 30.0) - 1.0).abs() < 1e-6);
        assert_eq!(curve.compute_gain(30.0, 2.0, 30.0), 0.0);
        assert_eq!(curve.compute_gain(45.0, 2.0, 30.0), 0.0);

        let mut prev = 1.0_f32;
        for step in 0..=300 {
            let d = step as f32 * 0.1;
            let g = curve.compute_gain(d, 2.0, 30.0);
            assert!(g.is_finite() && (0.0..=1.0).contains(&g));
            assert!(
                g <= prev + 1e-6,
                "curve {curve:?} was not monotonically non-increasing at d={d}"
            );
            prev = g;
        }
        let near_cutoff = curve.compute_gain(29.9, 2.0, 30.0);
        assert!(near_cutoff > 0.0 && near_cutoff < 0.05);

        assert_eq!(curve.compute_gain(f32::NAN, 2.0, 30.0), 0.0);
        assert_eq!(curve.compute_gain(f32::INFINITY, 2.0, 30.0), 0.0);
        assert_eq!(curve.compute_gain(f32::NEG_INFINITY, 2.0, 30.0), 0.0);
        assert_eq!(curve.compute_gain(5.0, f32::NAN, 30.0), 0.0);
        assert_eq!(curve.compute_gain(5.0, 2.0, f32::NAN), 0.0);
        assert_eq!(curve.compute_gain(5.0, 2.0, f32::INFINITY), 0.0);

        assert_eq!(curve.compute_gain(10.0, 20.0, 10.0), 0.0);
        assert_eq!(curve.compute_gain(15.0, 20.0, 10.0), 0.0);
        assert_eq!(curve.compute_gain(10.0, 10.0, 10.0), 0.0);
        assert_eq!(curve.compute_gain(0.0, 5.0, 0.0), 0.0);
        assert_eq!(curve.compute_gain(0.0, 5.0, -5.0), 0.0);
        let inverted_mid = curve.compute_gain(5.0, 20.0, 10.0);
        assert!(inverted_mid.is_finite() && (0.0..=1.0).contains(&inverted_mid));
    }

    let mut service = AudioService::headless();

    let initial_mixer = *service.mixer();
    let initial_listener = service.listener();
    service.set_master_volume(f32::NAN);
    service.set_sfx_volume(f32::INFINITY);
    service.set_listener(AudioListenerState {
        position: Vec3::new(f32::NAN, 0.0, 0.0),
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });
    assert_eq!(service.mixer(), &initial_mixer);
    assert_eq!(service.listener(), initial_listener);
    assert_eq!(service.telemetry().malformed_spatial_count, 1);
    assert_eq!(service.telemetry().sanitized_input_count, 3);

    for (vol, pitch) in [
        (f32::NAN, 1.0),
        (f32::INFINITY, 1.0),
        (f32::NEG_INFINITY, 1.0),
        (1.0, f32::NAN),
        (1.0, f32::INFINITY),
        (1.0, f32::NEG_INFINITY),
    ] {
        let out = service
            .play(
                AudioPlayRequest::procedural(
                    "bad_gain",
                    AudioBus::WorldSfx,
                    sample_patch("b", 0.1),
                )
                .with_volume(vol)
                .with_pitch(pitch),
                1,
            )
            .expect("malformed gain/pitch should not error");
        assert_eq!(out.rejection(), Some(AudioRejectionReason::InvalidGain));
    }
    assert_eq!(service.telemetry().invalid_gain_count, 6);

    for bad_spatial in [
        SpatialAudioParams::new(
            Vec3::new(f32::NAN, 0.0, 0.0),
            1.0,
            20.0,
            AttenuationCurve::Linear,
        ),
        SpatialAudioParams::new(
            Vec3::new(f32::INFINITY, 0.0, 0.0),
            1.0,
            20.0,
            AttenuationCurve::InverseDistance,
        ),
        SpatialAudioParams::new(
            Vec3::new(5.0, 0.0, 0.0),
            1.0,
            f32::NAN,
            AttenuationCurve::LogarithmicCutoff,
        ),
        SpatialAudioParams::new(Vec3::new(5.0, 0.0, 0.0), 1.0, 0.0, AttenuationCurve::Linear),
    ] {
        let out = service
            .play(
                AudioPlayRequest::procedural(
                    "bad_spatial",
                    AudioBus::WorldSfx,
                    sample_patch("sp", 0.2),
                )
                .with_spatial(bad_spatial),
                2,
            )
            .expect("malformed spatial request should not error");
        assert_eq!(
            out.rejection(),
            Some(AudioRejectionReason::CulledByDistance)
        );
    }
    assert_eq!(service.telemetry().culled_by_distance, 4);
    assert_eq!(service.telemetry().malformed_spatial_count, 5);

    let inverted_in_range = service
        .play(
            AudioPlayRequest::procedural(
                "inverted_near",
                AudioBus::WorldSfx,
                sample_patch("inv", 0.2),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(4.0, 0.0, 0.0),
                20.0,
                10.0,
                AttenuationCurve::InverseDistance,
            )),
            3,
        )
        .expect("inverted bounds in-range request should sanitize cleanly");
    let inv_handle = inverted_in_range
        .handle()
        .expect("in-range sanitized spatial request should play");
    assert!(inv_handle.effective_gain.is_finite() && inv_handle.effective_gain > 0.0);
    assert!(inv_handle.effective_gain <= 1.0);
    assert_eq!(service.telemetry().malformed_spatial_count, 6);

    let inverted_out_of_range = service
        .play(
            AudioPlayRequest::procedural(
                "inverted_far",
                AudioBus::WorldSfx,
                sample_patch("inv_far", 0.2),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(10.0, 0.0, 0.0),
                20.0,
                10.0,
                AttenuationCurve::InverseDistance,
            )),
            3,
        )
        .expect("inverted bounds out-of-range request should not error");
    assert_eq!(
        inverted_out_of_range.rejection(),
        Some(AudioRejectionReason::CulledByDistance)
    );
    assert_eq!(service.telemetry().malformed_spatial_count, 7);

    let pcm_out = service
        .play(
            AudioPlayRequest::new(
                "pcm_nan_probe",
                AudioBus::Ui,
                AudioSource::PcmBuffer {
                    samples: vec![0.25, f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.5],
                    sample_rate_hz: 44_100,
                },
            ),
            4,
        )
        .expect("pcm buffer with non-finite samples should sanitize cleanly");
    assert!(pcm_out.handle().is_some());
    assert_eq!(service.telemetry().sanitized_pcm_sample_count, 3);
    assert!(service.telemetry().sanitized_input_count >= 16);
}

#[test]
fn ac_aud_03_pie_stop_all_clears_active_voices_and_cooldown_table() {
    let mut service = AudioService::headless();

    for (seq, (bus, cue)) in [
        (AudioBus::Ui, "pie_ui"),
        (AudioBus::PlayerCritical, "pie_crit"),
        (AudioBus::WorldSfx, "pie_world"),
        (AudioBus::BgmAmbience, "pie_bgm"),
    ]
    .into_iter()
    .enumerate()
    {
        let req = AudioPlayRequest::procedural(cue, bus, sample_patch("pie", 4.0))
            .with_occlusion(AudioOcclusionParams::with_factor(0.5));
        let out = service
            .consume_command_event(AudioCommandEvent::play(50, seq as u32, req))
            .expect("pie play event should succeed")
            .expect("play command should yield outcome");
        assert!(out.handle().is_some());
    }

    let cooled = service
        .play(
            AudioPlayRequest::procedural("pie_world", AudioBus::WorldSfx, sample_patch("pie", 1.0)),
            50,
        )
        .expect("cooldown check should succeed");
    assert_eq!(cooled.rejection(), Some(AudioRejectionReason::Cooldown));
    assert_eq!(service.active_voices(), 4);
    assert!(service.cooldown_entry_count() >= 4);
    assert!(service.processed_event_key_count() >= 4);
    assert_eq!(service.active_occlusion_count(), 4);
    assert!(!service.is_pie_clean());

    service.stop_all();
    assert_eq!(service.active_voices(), 0);
    assert_eq!(service.cooldown_entry_count(), 0);
    assert_eq!(service.processed_event_key_count(), 0);
    assert_eq!(service.active_occlusion_count(), 0);
    assert!(service.is_pie_clean());
    assert_eq!(service.telemetry().stop_all_count, 1);

    let replayed = service
        .play(
            AudioPlayRequest::procedural("pie_world", AudioBus::WorldSfx, sample_patch("pie", 0.2)),
            50,
        )
        .expect("post-stop_all replay should succeed");
    assert!(replayed.handle().is_some());
}

#[test]
fn w4_high_concurrency_128_voice_stealing_deterministic_eviction_and_bit_exact_double_run() {
    let mut order_mix = AudioMixEngine::with_max_voices(44_100, 4, MasterDynamicsConfig::default());
    order_mix.push_pcm(vec![0.4; 1024], 44_100, 1);
    order_mix.push_pcm(vec![0.4; 1024], 44_100, 2);
    order_mix.push_pcm(vec![0.4; 1024], 44_100, 1);
    order_mix.push_pcm(vec![0.4; 1024], 44_100, 3);

    order_mix.push_pcm(vec![0.4; 1024], 44_100, 1);
    assert_eq!(
        order_mix.active_voice_sequences(),
        vec![(1, 2), (2, 1), (3, 3), (4, 1)]
    );
    order_mix.push_pcm(vec![0.4; 1024], 44_100, 1);
    assert_eq!(
        order_mix.active_voice_sequences(),
        vec![(1, 2), (3, 3), (4, 1), (5, 1)]
    );
    order_mix.push_pcm(vec![0.4; 1024], 44_100, 0);
    assert_eq!(
        order_mix.active_voice_sequences(),
        vec![(1, 2), (3, 3), (4, 1), (5, 1)]
    );

    struct StressRunResult {
        waveform: Vec<f32>,
        sequences: Vec<(u64, u8)>,
        stolen: u64,
        state_hash: u64,
        record_bits: Vec<(u32, u32)>,
    }

    fn run_128_voice_stress() -> StressRunResult {
        let mut mix = AudioMixEngine::with_max_voices(44_100, 16, MasterDynamicsConfig::default());
        let mut service = AudioService::new(
            AudioServiceConfig::headless()
                .with_rng_seed(0x0042_CAFE_BEEF_0128)
                .with_bus_policy(
                    AudioBus::WorldSfx,
                    AudioBusPolicy {
                        max_polyphony: 16,
                        cooldown_ms: 0,
                        max_same_cue: 16,
                        fade_out_ms: 15,
                        pitch_jitter_ratio: 0.05,
                        volume: 1.0,
                    },
                ),
        );

        let mut waveform = Vec::with_capacity(2048);
        let mut chunk = vec![0.0_f32; 128];

        for idx in 0..128_u32 {
            let bus = match idx % 16 {
                0 => AudioBus::Ui,
                1 | 2 => AudioBus::PlayerCritical,
                3 => AudioBus::BgmAmbience,
                _ => AudioBus::WorldSfx,
            };
            let polarity = if idx % 2 == 0 { 0.9_f32 } else { -0.9_f32 };
            let pcm = vec![polarity; 4096];
            mix.push_pcm_on_bus(bus, pcm, 44_100, 1.0);

            let req = AudioPlayRequest::procedural(
                format!("stress_128_{idx}"),
                bus,
                sample_patch("stress", 3.0),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new((idx % 20) as f32 + 1.0, 0.0, 0.0),
                1.0,
                30.0,
                AttenuationCurve::InverseDistance,
            ));
            let _ = service
                .play(req, u64::from(idx / 8) + 1)
                .expect("128 voice stress play should not error");

            if idx % 8 == 7 {
                mix.fill_interleaved(&mut chunk, 1);
                waveform.extend_from_slice(&chunk);
            }
        }

        let stolen_before_empty = service.telemetry().stolen_voices;
        let empty_out = service
            .play(
                AudioPlayRequest::new(
                    "empty_pcm_probe",
                    AudioBus::WorldSfx,
                    AudioSource::PcmBuffer {
                        samples: Vec::new(),
                        sample_rate_hz: 44_100,
                    },
                ),
                20,
            )
            .expect("empty pcm should be rejected cleanly");
        assert_eq!(
            empty_out.rejection(),
            Some(AudioRejectionReason::InvalidGain)
        );
        assert_eq!(service.telemetry().stolen_voices, stolen_before_empty);

        let record_bits: Vec<(u32, u32)> = service
            .played_records()
            .iter()
            .map(|r| (r.effective_gain.to_bits(), r.effective_pitch.to_bits()))
            .collect();

        StressRunResult {
            waveform,
            sequences: mix.active_voice_sequences(),
            stolen: mix.stolen_voice_count(),
            state_hash: service.state_hash(),
            record_bits,
        }
    }

    let run_a = run_128_voice_stress();
    let run_b = run_128_voice_stress();

    assert_eq!(run_a.waveform.len(), run_b.waveform.len());
    for (a, b) in run_a.waveform.iter().zip(run_b.waveform.iter()) {
        assert_eq!(a.to_bits(), b.to_bits());
        assert!(a.is_finite());
        assert!(a.abs() <= HARD_LIMITER_CEILING_LINEAR);
    }
    for (idx, pair) in run_a.waveform.windows(2).enumerate() {
        assert!(
            (pair[1] - pair[0]).abs() < 0.5,
            "128-voice stealing produced click jump at sample {idx}"
        );
    }
    assert_eq!(run_a.sequences, run_b.sequences);
    assert_eq!(run_a.sequences.len(), 16);
    assert!(
        run_a
            .sequences
            .iter()
            .all(|&(_, prio)| prio >= AudioBus::PlayerCritical.priority())
    );
    assert_eq!(run_a.stolen, run_b.stolen);
    assert!(run_a.stolen >= 50);
    assert_eq!(run_a.state_hash, run_b.state_hash);
    assert_eq!(run_a.record_bits, run_b.record_bits);
    assert_eq!(run_a.record_bits.len(), 128);

    let mut nan_mix = AudioMixEngine::with_max_voices(44_100, 16, MasterDynamicsConfig::default());
    let mut dirty_pcm = vec![0.75_f32; 512];
    dirty_pcm[8] = f32::NAN;
    dirty_pcm[16] = f32::INFINITY;
    dirty_pcm[24] = f32::NEG_INFINITY;
    nan_mix.push_pcm_on_bus(AudioBus::WorldSfx, dirty_pcm, 44_100, 1.0);
    let mut out = vec![0.0_f32; 128];
    nan_mix.fill_interleaved(&mut out, 1);
    assert_eq!(nan_mix.sanitized_sample_count(), 3);
    assert!(
        out.iter()
            .all(|&sample| sample.is_finite() && sample.abs() <= HARD_LIMITER_CEILING_LINEAR)
    );
}

#[test]
fn w4_reverb_zone_priority_blending_overlap_boundary_transitions_and_nan_guards() {
    let low_hall = ReverbZone::new(
        10,
        1,
        ReverbZoneShape::Box {
            center: Vec3::ZERO,
            half_extents: Vec3::new(20.0, 10.0, 20.0),
            fade_distance: 5.0,
        },
        ReverbPresetParams::hall(),
    );
    let high_room = ReverbZone::new(
        20,
        5,
        ReverbZoneShape::Sphere {
            center: Vec3::new(0.0, 0.0, 0.0),
            inner_radius: 4.0,
            outer_radius: 10.0,
        },
        ReverbPresetParams::small_room(),
    );

    let inside_high = evaluate_reverb_zones(
        [&low_hall, &high_room],
        Vec3::new(2.0, 0.0, 0.0),
        ReverbPresetParams::dry(),
    );
    assert_eq!(inside_high.dominant_zone_id, Some(20));
    assert!((inside_high.params.wet_mix - ReverbPresetParams::small_room().wet_mix).abs() < 1e-5);

    let mut prev_wet = inside_high.params.wet_mix;
    for step in 4..=12 {
        let x = step as f32;
        let eval = evaluate_reverb_zones(
            [&low_hall, &high_room],
            Vec3::new(x, 0.0, 0.0),
            ReverbPresetParams::dry(),
        );
        assert!(eval.params.wet_mix.is_finite());
        assert!(
            eval.params.wet_mix >= prev_wet - 1e-5,
            "reverb boundary transition should be monotonic at x={x}"
        );
        prev_wet = eval.params.wet_mix;
    }

    let in_low_only = evaluate_reverb_zones(
        [&low_hall, &high_room],
        Vec3::new(15.0, 0.0, 0.0),
        ReverbPresetParams::dry(),
    );
    assert_eq!(in_low_only.dominant_zone_id, Some(10));
    assert!((in_low_only.params.wet_mix - ReverbPresetParams::hall().wet_mix).abs() < 1e-5);

    let outside_all = evaluate_reverb_zones(
        [&low_hall, &high_room],
        Vec3::new(30.0, 0.0, 0.0),
        ReverbPresetParams::dry(),
    );
    assert_eq!(outside_all.dominant_zone_id, None);
    assert_eq!(outside_all.active_zone_count, 0);
    assert_eq!(outside_all.params.wet_mix, 0.0);

    let zone_a = ReverbZone::new(
        100,
        3,
        ReverbZoneShape::Sphere {
            center: Vec3::new(-2.0, 0.0, 0.0),
            inner_radius: 4.0,
            outer_radius: 8.0,
        },
        ReverbPresetParams::small_room(),
    );
    let zone_b = ReverbZone::new(
        200,
        3,
        ReverbZoneShape::Sphere {
            center: Vec3::new(2.0, 0.0, 0.0),
            inner_radius: 4.0,
            outer_radius: 8.0,
        },
        ReverbPresetParams::cavern(),
    );
    let order_ab = evaluate_reverb_zones([&zone_a, &zone_b], Vec3::ZERO, ReverbPresetParams::dry());
    let order_ba = evaluate_reverb_zones([&zone_b, &zone_a], Vec3::ZERO, ReverbPresetParams::dry());
    assert_eq!(
        order_ab.params.wet_mix.to_bits(),
        order_ba.params.wet_mix.to_bits()
    );
    assert_eq!(order_ab.dominant_zone_id, Some(100));
    assert_eq!(order_ba.dominant_zone_id, Some(100));
    let expected_mid_wet =
        0.5 * (ReverbPresetParams::small_room().wet_mix + ReverbPresetParams::cavern().wet_mix);
    assert!((order_ab.params.wet_mix - expected_mid_wet).abs() < 1e-5);

    let mut smoother = ReverbZoneSmoother::new(ReverbPresetParams::dry(), 0.2);
    let target = evaluate_reverb_zones(
        [&zone_b],
        Vec3::new(2.0, 0.0, 0.0),
        ReverbPresetParams::dry(),
    );
    let first = smoother.step(target, 1.0 / 60.0);
    assert!(first.wet_mix > 0.0 && first.wet_mix < target.params.wet_mix);
    for _ in 0..120 {
        let _ = smoother.step(target, 1.0 / 60.0);
    }
    assert!((smoother.current().wet_mix - target.params.wet_mix).abs() < 1e-3);

    let nan_eval = evaluate_reverb_zones(
        [&zone_b],
        Vec3::new(f32::NAN, 0.0, 0.0),
        ReverbPresetParams::dry(),
    );
    assert_eq!(nan_eval.params.wet_mix, 0.0);
    assert_eq!(nan_eval.dominant_zone_id, None);

    let mut service = AudioService::headless();
    let bad_zone = ReverbZone::new(
        999,
        1,
        ReverbZoneShape::Sphere {
            center: Vec3::new(f32::NAN, 0.0, 0.0),
            inner_radius: 1.0,
            outer_radius: -5.0,
        },
        ReverbPresetParams::cavern(),
    );
    assert!(!service.upsert_reverb_zone(bad_zone));
    assert_eq!(service.reverb_zone_count(), 0);
    assert!(service.telemetry().sanitized_input_count >= 1);

    assert!(service.upsert_reverb_zone(low_hall));
    assert!(service.upsert_reverb_zone(high_room));
    service.set_listener(AudioListenerState {
        position: Vec3::ZERO,
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });
    for tick in 1..=60 {
        service.advance_sim_tick(tick);
    }
    assert_eq!(service.dominant_reverb_zone_id(), Some(20));
    assert!(service.reverb_state().wet_mix > 0.2);
    assert!(service.telemetry().reverb_transition_steps >= 60);
}

#[test]
fn w4_multi_obstacle_occlusion_obstruction_smoothing_and_multi_moving_listener_boundaries() {
    let pure_obstruction = aggregate_obstacles(&[
        AudioObstacleSample::obstruction_only(0.4),
        AudioObstacleSample::obstruction_only(0.5),
    ]);
    assert_eq!(pure_obstruction.occlusion, 0.0);
    assert!((pure_obstruction.obstruction - 0.7).abs() < 1e-5);
    assert!((pure_obstruction.direct_attenuation_factor - 0.7).abs() < 1e-5);
    assert!((pure_obstruction.reverb_send_scale - 1.0).abs() < 1e-6);

    let mixed_obstacles = aggregate_obstacles(&[
        AudioObstacleSample::new(0.5, 0.2),
        AudioObstacleSample::new(0.5, 0.0).with_thickness(1.2),
        AudioObstacleSample::new(f32::NAN, f32::NEG_INFINITY).with_thickness(f32::NAN),
    ]);
    assert!(
        mixed_obstacles.occlusion.is_finite() && (0.0..=1.0).contains(&mixed_obstacles.occlusion)
    );
    assert!(mixed_obstacles.direct_attenuation_factor >= mixed_obstacles.occlusion);
    assert!((mixed_obstacles.reverb_send_scale - (1.0 - mixed_obstacles.occlusion)).abs() < 1e-5);

    let mut occ_smoother = OcclusionSmoother::new(0.0, 0.0, 0.05, 0.15);
    occ_smoother.set_targets(0.8, 0.4);
    let (mid_occ, mid_obs) = occ_smoother.step(0.02);
    assert!(mid_occ > 0.0 && mid_occ < 0.8);
    assert!(mid_obs > 0.0 && mid_obs < 0.4);
    for _ in 0..40 {
        let _ = occ_smoother.step(1.0 / 60.0);
    }
    assert!((occ_smoother.current_occlusion() - 0.8).abs() < 1e-2);
    assert!((occ_smoother.current_obstruction() - 0.4).abs() < 1e-2);

    let spatial = SpatialAudioParams::new(
        Vec3::new(50.0, 0.0, 0.0),
        2.0,
        20.0,
        AttenuationCurve::Linear,
    );
    let listeners = [
        (0_u32, AudioListenerState::default()),
        (
            1_u32,
            AudioListenerState {
                position: Vec3::new(45.0, 0.0, 0.0),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            },
        ),
        (
            2_u32,
            AudioListenerState {
                position: Vec3::new(55.0, 0.0, 0.0),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            },
        ),
    ];
    let multi = evaluate_multi_listener_spatial_gain(&spatial, &listeners, None)
        .expect("secondary listener within range should hear source");
    assert_eq!(multi.listener_id, 1);
    assert!((multi.distance - 5.0).abs() < 1e-5);

    let mut service = AudioService::headless();
    service.set_listener(AudioListenerState {
        position: Vec3::ZERO,
        forward: Vec3::ZERO,
        up: Vec3::ZERO,
    });
    assert!(service.listener().is_valid());

    let culled = service
        .play(
            AudioPlayRequest::procedural(
                "far_alarm",
                AudioBus::WorldSfx,
                sample_patch("alarm", 4.0),
            )
            .with_spatial(spatial),
            1,
        )
        .expect("single listener far play should not error");
    assert_eq!(
        culled.rejection(),
        Some(AudioRejectionReason::CulledByDistance)
    );

    service.set_secondary_listener(
        1,
        AudioListenerState {
            position: Vec3::new(48.0, 0.0, 0.0),
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        },
    );
    assert_eq!(service.listener_count(), 2);

    let heard = service
        .play(
            AudioPlayRequest::procedural(
                "far_alarm",
                AudioBus::WorldSfx,
                sample_patch("alarm", 4.0),
            )
            .with_spatial(spatial),
            1,
        )
        .expect("multi-listener play should succeed")
        .handle()
        .expect("secondary listener should bring source into range");

    let initial_state = service
        .set_voice_obstacles(
            heard.voice_id,
            &[
                AudioObstacleSample::occlusion_only(0.6),
                AudioObstacleSample::obstruction_only(0.5),
            ],
            None,
        )
        .expect("voice obstacles update should succeed");
    assert_eq!(initial_state.occlusion_factor, 0.0);

    for tick in 2..=32 {
        service.set_listener(AudioListenerState {
            position: Vec3::new(tick as f32 * 0.1, 0.0, 0.0),
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        });
        service.advance_sim_tick(tick);
        assert!(service.listener_velocity().is_finite());
    }
    let converged = service
        .voice_occlusion(heard.voice_id)
        .expect("active voice should retain smoothed occlusion state");
    assert!(converged.occlusion_factor > 0.7);
    assert!(service.voice_reverb_send_scale(heard.voice_id) < 0.5);
    assert!(service.listener_velocity().x > 0.0);
}

#[test]
fn w4_pie_stop_all_zero_residue_muted_bus_restoration_and_exact_state_hash_restore() {
    let mut service = AudioService::new(AudioServiceConfig::headless().with_rng_seed(0x1337_5EED));
    service.set_master_volume(0.75);
    service.set_sfx_volume(0.9);
    service.set_bus_muted(AudioBus::BgmAmbience, true);
    service.set_listener(AudioListenerState {
        position: Vec3::new(1.0, 2.0, 3.0),
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });
    service.set_secondary_listener(
        2,
        AudioListenerState {
            position: Vec3::new(-4.0, 1.0, 2.0),
            forward: Vec3::X,
            up: Vec3::Y,
        },
    );
    assert!(service.upsert_reverb_zone(ReverbZone::new(
        7,
        2,
        ReverbZoneShape::Sphere {
            center: Vec3::new(1.0, 2.0, 3.0),
            inner_radius: 5.0,
            outer_radius: 15.0,
        },
        ReverbPresetParams::hall(),
    )));
    service.advance_sim_tick(1);
    assert!(service.is_pie_clean());

    let pre_pie_hash = service.state_hash();
    let pre_pie_snapshot = service.capture_pie_snapshot();

    service.set_master_volume(0.2);
    service.set_bus_muted(AudioBus::BgmAmbience, false);
    service.set_bus_muted(AudioBus::Ui, true);
    service.remove_secondary_listener(2);
    service.set_secondary_listener(
        9,
        AudioListenerState {
            position: Vec3::new(10.0, 0.0, 0.0),
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        },
    );
    assert!(service.upsert_reverb_zone(ReverbZone::new(
        88,
        10,
        ReverbZoneShape::Box {
            center: Vec3::ZERO,
            half_extents: Vec3::splat(30.0),
            fade_distance: 4.0,
        },
        ReverbPresetParams::cavern(),
    )));

    let mut last_world_voice = None;
    for seq in 0..128_u32 {
        let req = AudioPlayRequest::procedural(
            format!("pie_chaos_{seq}"),
            AudioBus::WorldSfx,
            sample_patch("chaos", 5.0),
        )
        .with_occlusion(AudioOcclusionParams::with_factor(0.5));
        if let Some(outcome) = service
            .consume_command_event(AudioCommandEvent::play(10, seq, req))
            .expect("pie chaos event should succeed")
            && let Some(handle) = outcome.handle()
        {
            last_world_voice = Some(handle.voice_id);
        }
    }
    if let Some(vid) = last_world_voice {
        let _ = service.set_voice_obstacles(vid, &[AudioObstacleSample::new(0.7, 0.3)], None);
    }
    service.advance_sim_tick(15);
    assert!(!service.is_pie_clean());
    assert_ne!(service.state_hash(), pre_pie_hash);

    service.restore_pie_snapshot(&pre_pie_snapshot);

    assert!(service.is_pie_clean());
    assert_eq!(service.active_voices(), 0);
    assert_eq!(service.active_occlusion_count(), 0);
    assert_eq!(service.cooldown_entry_count(), 0);
    assert_eq!(service.processed_event_key_count(), 0);
    assert!(service.played_records().is_empty());
    assert!(service.telemetry().last_occlusion_milli.is_none());
    assert!(service.telemetry().active_reverb_zone_id.is_none());
    assert_eq!(service.telemetry().reverb_wet_milli, 0);

    assert!(service.is_bus_muted(AudioBus::BgmAmbience));
    assert!(!service.is_bus_muted(AudioBus::Ui));
    assert_eq!(service.listener_count(), 2);
    assert_eq!(service.reverb_zone_count(), 1);
    assert_eq!(service.state_hash(), pre_pie_hash);

    let muted_bgm = service
        .play(
            AudioPlayRequest::procedural(
                "post_pie_bgm",
                AudioBus::BgmAmbience,
                sample_patch("b", 1.0),
            ),
            20,
        )
        .expect("muted bgm should not error");
    assert_eq!(muted_bgm.rejection(), Some(AudioRejectionReason::Muted));

    let restored_ui = service
        .play(
            AudioPlayRequest::procedural("post_pie_ui", AudioBus::Ui, sample_patch("u", 0.2)),
            20,
        )
        .expect("restored ui bus should play");
    assert!(restored_ui.handle().is_some());
}
