use std::alloc::{GlobalAlloc, Layout, System as SystemAlloc};
use std::cell::Cell;

use unbound_engine_audio::{
    AttenuationCurve, AudioBus, AudioCommand, AudioCommandEvent, AudioListenerState,
    AudioMixEngine, AudioObstacleSample, AudioOcclusionParams, AudioPlayOutcome, AudioPlayRequest,
    AudioPlugin, AudioRejectionReason, AudioService, AudioSnapshotBlender, AudioSource,
    BusDuckingController, DopplerConfig, Envelope, LoopConfig, MasterDynamicsConfig,
    MixerSnapshotPreset, OcclusionObstacle, OcclusionRaySolver, OcclusionSolverConfig,
    OnePoleLowPass, PriorityGroupPolicy, ProceduralSynth, ReverbPresetParams, ReverbZone,
    ReverbZoneBounds, ReverbZoneEntry, ReverbZoneMixer, ReverbZoneShape, SfxPatch, SfxVoiceSpec,
    SoftLimiter, SpatialAudioParams, VoicePreemptionStrategy, Waveform, evaluate_occlusion_ray,
    trace_occlusion_ray, trace_occlusion_ray_into,
};
use unbound_engine_core::{Blake3Hasher, EngineApp, PieParticipant, Vec3};

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|count| count.set(count.get() + 1));
                let _ = ALLOC_BYTES.try_with(|bytes| bytes.set(bytes.get() + layout.size()));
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
                let _ = ALLOC_COUNT.try_with(|count| count.set(count.get() + 1));
                let _ = ALLOC_BYTES.try_with(|bytes| bytes.set(bytes.get() + layout.size()));
            }
        });
        unsafe { SystemAlloc.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|count| count.set(count.get() + 1));
                let _ = ALLOC_BYTES.try_with(|bytes| bytes.set(bytes.get() + new_size));
            }
        });
        unsafe { SystemAlloc.realloc(ptr, layout, new_size) }
    }
}

fn measure_thread_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    ALLOC_COUNT.with(|count| count.set(0));
    ALLOC_BYTES.with(|bytes| bytes.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    let result = f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    let allocs = ALLOC_COUNT.with(Cell::get);
    let bytes = ALLOC_BYTES.with(Cell::get);
    (result, allocs, bytes)
}

fn hash_f32_slice(samples: &[f32]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(samples.len() as u64);
    for &s in samples {
        hasher.write_u32(s.to_bits());
    }
    hasher.finalize()
}

fn sample_patch(name: &'static str, duration_secs: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![
            SfxVoiceSpec {
                waveform: Waveform::Sine,
                start_freq_hz: 330.0,
                end_freq_hz: 660.0,
                delay_secs: 0.0,
                duration_secs,
                gain: 0.5,
                envelope: Envelope::percussive(0.004, 0.02),
            },
            SfxVoiceSpec {
                waveform: Waveform::Triangle,
                start_freq_hz: 220.0,
                end_freq_hz: 180.0,
                delay_secs: 0.005,
                duration_secs: (duration_secs - 0.005).max(0.01),
                gain: 0.35,
                envelope: Envelope::chime(0.003, 0.025),
            },
        ],
    }
}

#[test]
fn steady_state_multichannel_mix_dsp_and_voice_recycling_zero_alloc() {
    let synth = ProceduralSynth::new(48_000);
    let voice_short = synth.render_patch(&sample_patch("short_hit", 0.012), 0.75);
    let voice_long = synth.render_patch(&sample_patch("long_hit", 0.025), 0.65);

    let mut mix = AudioMixEngine::with_max_voices(48_000, 4, MasterDynamicsConfig::default());
    mix.set_master_lowpass_cutoff_hz(Some(4_200.0));
    mix.set_soft_limiter(SoftLimiter::new(0.72, 0.891).with_drive(1.2));

    let mut out_stereo = vec![0.0_f32; 256 * 2];
    let mut out_quad = vec![0.0_f32; 256 * 4];
    let mut out_surround = vec![0.0_f32; 256 * 6];
    let mut dsp_scratch = vec![0.0_f32; 256];
    let mut lpf = OnePoleLowPass::new(2_400.0, 48_000.0);
    let limiter = SoftLimiter::new(0.7, 0.95).with_drive(1.1);

    // Warm up the recycled voice buffer pool across active + fading voices.
    for round in 0..8 {
        mix.push_pcm_slice(&voice_long, 48_000, (round % 4) as u8);
        mix.push_pcm_slice_on_bus(AudioBus::WorldSfx, &voice_short, 48_000, 0.85);
        mix.fill_interleaved(&mut out_stereo, 2);
    }
    for _ in 0..16 {
        mix.fill_interleaved(&mut out_stereo, 2);
    }
    assert_eq!(mix.active_voice_count(), 0);
    assert_eq!(mix.fading_voice_count(), 0);

    let (_, allocs, bytes) = measure_thread_allocs(|| {
        for block in 0..90 {
            if block % 3 == 0 {
                mix.push_pcm_slice(&voice_short, 48_000, 1);
            }
            if block % 4 == 0 {
                mix.push_pcm_slice_on_bus(AudioBus::PlayerCritical, &voice_long, 44_100, 0.9);
            }
            if block % 5 == 0 {
                mix.push_pcm_slice_on_bus(AudioBus::Ui, &voice_short, 48_000, 0.8);
            }
            match block % 3 {
                0 => mix.fill_interleaved(&mut out_stereo, 2),
                1 => mix.fill_interleaved(&mut out_quad, 4),
                _ => mix.fill_interleaved(&mut out_surround, 6),
            }
            for (dst, src) in dsp_scratch.iter_mut().zip(out_stereo.chunks_exact(2)) {
                *dst = src[0];
            }
            lpf.process_slice(&mut dsp_scratch);
            limiter.process_slice(&mut dsp_scratch);
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state multi-channel mix/DSP must perform 0 heap allocs (got {bytes} bytes)"
    );
    assert!(mix.peak_abs_sample() > 0.0);
    assert!(mix.peak_abs_sample() <= mix.ceiling_linear() + 1e-6);
}

#[test]
fn steady_state_synth_occlusion_snapshot_ducking_reverb_zero_alloc() {
    let synth = ProceduralSynth::new(44_100);
    let patch = sample_patch("zero_alloc_synth", 0.04);
    let reference_pcm = synth.render_patch(&patch, 0.85);
    let mut synth_scratch = Vec::with_capacity(reference_pcm.len() + 64);
    synth.render_patch_into(&patch, 0.85, &mut synth_scratch);
    assert_eq!(synth_scratch, reference_pcm);

    let obstacles = [
        OcclusionObstacle::aabb(1, Vec3::new(-1.0, -1.0, -3.0), Vec3::new(1.0, 1.0, -2.0), 0.5),
        OcclusionObstacle::sphere(2, Vec3::new(0.0, 0.0, -5.0), 0.8, 0.4),
    ];
    let occ_cfg = OcclusionSolverConfig::default();
    let mut occ_solver = OcclusionRaySolver::new(occ_cfg);
    let mut hit_scratch = Vec::with_capacity(8);
    let (ref_eval, ref_hits) =
        trace_occlusion_ray(Vec3::new(0.0, 0.0, -8.0), Vec3::ZERO, &obstacles, occ_cfg);
    let _ = occ_solver.step_ray(Vec3::new(0.0, 0.0, -8.0), Vec3::ZERO, &obstacles, 1.0 / 60.0);

    let mut blender = AudioSnapshotBlender::new();
    blender.register_standard_presets();
    assert!(blender.activate_preset(MixerSnapshotPreset::PauseMenu, 0.5));

    let mut ducking = BusDuckingController::new();
    ducking.register_standard_presets();
    assert!(ducking.trigger_for_playback(AudioBus::PlayerCritical, "vo_alert") > 0);

    let mut reverb_mixer = ReverbZoneMixer::default();
    assert!(reverb_mixer.upsert_zone(ReverbZoneEntry::new(
        1,
        1,
        ReverbZoneBounds::sphere(Vec3::ZERO, 2.0, 10.0),
        ReverbPresetParams::small_room(),
    )));
    assert!(reverb_mixer.upsert_zone(ReverbZoneEntry::new(
        2,
        2,
        ReverbZoneBounds::aabb(Vec3::new(-3.0, -3.0, -3.0), Vec3::new(3.0, 3.0, 3.0), 3.0),
        ReverbPresetParams::hall(),
    )));
    let _ = reverb_mixer.step(Vec3::new(0.5, 0.0, 0.0), 1.0 / 60.0);

    let (_, allocs, bytes) = measure_thread_allocs(|| {
        for tick in 0..60 {
            synth.render_patch_into(&patch, 0.85, &mut synth_scratch);
            assert_eq!(synth_scratch.len(), reference_pcm.len());

            let eval_only =
                evaluate_occlusion_ray(Vec3::new(0.0, 0.0, -8.0), Vec3::ZERO, &obstacles, occ_cfg);
            let eval_into = trace_occlusion_ray_into(
                Vec3::new(0.0, 0.0, -8.0),
                Vec3::ZERO,
                &obstacles,
                occ_cfg,
                &mut hit_scratch,
            );
            assert_eq!(eval_only, ref_eval);
            assert_eq!(eval_into, ref_eval);
            assert_eq!(hit_scratch.as_slice(), ref_hits.as_slice());

            let _ = occ_solver.step_ray(
                Vec3::new(0.0, 0.0, -8.0 + (tick as f32) * 0.02),
                Vec3::ZERO,
                &obstacles,
                1.0 / 60.0,
            );
            let _ = blender.step(1.0 / 60.0);
            let _ = ducking.step(1.0 / 60.0);
            let _ = reverb_mixer.step(Vec3::new((tick as f32) * 0.05, 0.0, 0.0), 1.0 / 60.0);
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state synth/occlusion/snapshot/ducking/reverb must do 0 allocs (got {bytes} bytes)"
    );
}

#[test]
fn steady_state_service_spatial_cooldown_and_consume_system_zero_alloc() {
    let mut app = EngineApp::new();
    app.add_plugin(AudioPlugin::headless());
    app.initialize();
    {
        let service = app
            .resources_mut()
            .get_mut::<AudioService>()
            .expect("AudioService resource");
        service.register_standard_ducking_presets();
        assert!(service.register_priority_group(PriorityGroupPolicy::new("combat", 8, 0, 5)));
        service.set_secondary_listener(
            1,
            AudioListenerState {
                position: Vec3::new(6.0, 0.0, 0.0),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            },
        );
        service.upsert_reverb_zone(ReverbZone::new(
            1,
            1,
            ReverbZoneShape::Sphere {
                center: Vec3::ZERO,
                inner_radius: 2.0,
                outer_radius: 12.0,
            },
            ReverbPresetParams::small_room(),
        ));
        let handle = service
            .play(
                AudioPlayRequest::new(
                    "footstep_stone",
                    AudioBus::WorldSfx,
                    AudioSource::PcmBuffer {
                        samples: vec![0.25_f32; 64],
                        sample_rate_hz: 44_100,
                    },
                )
                .with_spatial(SpatialAudioParams::new(
                    Vec3::new(1.0, 0.0, 0.0),
                    1.0,
                    20.0,
                    AttenuationCurve::Linear,
                ))
                .with_occlusion(AudioOcclusionParams::with_factor(0.35)),
                1,
            )
            .expect("initial spatial play")
            .handle()
            .expect("initial voice handle");
        let _ = service.set_voice_obstacles(
            handle.voice_id,
            &[AudioObstacleSample::new(0.4, 0.2)],
            Some(AudioOcclusionParams::with_factor(0.35)),
        );
        service.advance_sim_tick(2);
    }

    // Warm up EngineApp fixed tick & event dispatch.
    let _ = app.step_frame(1.0 / 60.0);
    let _ = app.step_frame(1.0 / 60.0);

    // Prepare duplicate command event to verify zero-alloc command draining.
    let dup_event = AudioCommandEvent {
        sim_tick: 2,
        event_seq: 77,
        command: AudioCommand::SetListener(AudioListenerState {
            position: Vec3::new(0.25, 0.0, 0.0),
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        }),
    };
    {
        let service = app
            .resources_mut()
            .get_mut::<AudioService>()
            .expect("AudioService resource");
        let _ = service.consume_command_event_ref(&dup_event);
    }

    let dup_slice = [dup_event];

    let (_, allocs, bytes) = measure_thread_allocs(|| {
        for _ in 0..30 {
            let _ = app.step_frame(1.0 / 60.0);
        }
        let service = app
            .resources_mut()
            .get_mut::<AudioService>()
            .expect("AudioService resource");
        for _ in 0..30 {
            let processed = service.consume_event_slice_discard(&dup_slice);
            assert_eq!(processed, 1);
        }
    });

    assert_eq!(
        allocs, 0,
        "steady-state AudioConsumeSystem and command draining must do 0 allocs (got {bytes} bytes)"
    );

    // Verify spatial multi-listener + cooldown-rejected AudioService::play() does 0 heap allocs.
    let mut service = AudioService::headless();
    service.set_secondary_listener(
        1,
        AudioListenerState {
            position: Vec3::new(8.0, 0.0, 0.0),
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        },
    );
    let _ = service
        .play(
            AudioPlayRequest::new(
                "spark_hit",
                AudioBus::WorldSfx,
                AudioSource::PcmBuffer {
                    samples: vec![0.4_f32; 32],
                    sample_rate_hz: 44_100,
                },
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(2.0, 0.0, 0.0),
                1.0,
                25.0,
                AttenuationCurve::Linear,
            )),
            10,
        )
        .expect("warmup play");

    let mut cooldown_requests: Vec<AudioPlayRequest> = (0..16)
        .map(|_| AudioPlayRequest {
            cue_id: String::from("spark_hit"),
            bus: AudioBus::WorldSfx,
            source: AudioSource::PcmBuffer {
                samples: Vec::new(),
                sample_rate_hz: 44_100,
            },
            volume: 0.9,
            pitch: 1.0,
            apply_pitch_jitter: false,
            loop_config: LoopConfig::default(),
            spatial: Some(SpatialAudioParams::new(
                Vec3::new(2.0, 0.0, 0.0),
                1.0,
                25.0,
                AttenuationCurve::Linear,
            )),
            source_velocity: Some(Vec3::new(5.0, 0.0, 0.0)),
            occlusion: Some(AudioOcclusionParams::with_factor(0.3)),
            duration_override_secs: None,
            priority_group: None,
            voice_priority: None,
        })
        .collect();

    let (_, play_allocs, play_bytes) = measure_thread_allocs(|| {
        for req in cooldown_requests.drain(..) {
            let outcome = service.play(req, 10).expect("cooldown check");
            assert_eq!(
                outcome,
                AudioPlayOutcome::Skipped(AudioRejectionReason::Cooldown)
            );
        }
    });

    assert_eq!(
        play_allocs, 0,
        "spatial cooldown-rejected play must do 0 heap allocs (got {play_bytes} bytes)"
    );
}

#[test]
fn multichannel_mix_fade_preemption_bit_exact_determinism() {
    let run_pipeline = |channels: usize| -> ([u8; 32], u64, u32) {
        let synth = ProceduralSynth::new(48_000);
        let p_low = synth.render_patch(&sample_patch("low_amb", 0.06), 0.7);
        let p_mid = synth.render_patch(&sample_patch("mid_sfx", 0.04), 0.85);
        let p_high = synth.render_patch(&sample_patch("high_crit", 0.03), 0.95);

        let mut mix = AudioMixEngine::with_max_voices(48_000, 3, MasterDynamicsConfig::default());
        mix.set_soft_limiter(SoftLimiter::new(0.7, 0.891).with_drive(1.15));

        let mut all_samples = Vec::new();
        let mut block = vec![0.0_f32; 128 * channels];

        for step in 0..24 {
            match step % 4 {
                0 => {
                    mix.set_master_lowpass_cutoff_hz(Some(3_600.0));
                    mix.push_pcm_slice_on_bus(AudioBus::BgmAmbience, &p_low, 48_000, 0.8);
                }
                1 => {
                    mix.push_pcm_slice_on_bus(AudioBus::WorldSfx, &p_mid, 44_100, 0.9);
                }
                2 => {
                    mix.set_master_lowpass_cutoff_hz(None);
                    mix.push_pcm_slice_on_bus(AudioBus::PlayerCritical, &p_high, 48_000, 1.0);
                }
                _ => {
                    mix.push_pcm_slice(&p_high, 48_000, 3);
                }
            }
            mix.fill_interleaved(&mut block, channels);
            all_samples.extend_from_slice(&block);
        }

        // Verify all channels in each interleaved frame are identical and finite.
        for frame in all_samples.chunks_exact(channels) {
            let first_bits = frame[0].to_bits();
            assert!(frame[0].is_finite());
            for &ch_sample in &frame[1..] {
                assert_eq!(ch_sample.to_bits(), first_bits);
            }
        }

        (
            hash_f32_slice(&all_samples),
            mix.stolen_voice_count(),
            mix.peak_abs_sample().to_bits(),
        )
    };

    for channels in [1_usize, 2, 4, 6] {
        let run_a = run_pipeline(channels);
        let run_b = run_pipeline(channels);
        assert_eq!(
            run_a, run_b,
            "multi-channel ({channels}ch) mix + fade + preemption must be bit-exact across runs"
        );
        assert!(
            run_a.1 > 0,
            "expected priority preemption steals to occur for {channels}ch test"
        );
    }
}

#[test]
fn boundary_sample_rates_and_silence_clipping_clamping_determinism() {
    let boundary_rates = [0_u32, 100, 8_000, 44_100, 48_000, 96_000, 192_000];

    for &sr in &boundary_rates {
        let run_once = || {
            let mut mix = AudioMixEngine::new(sr);
            let ceiling = mix.ceiling_linear();

            // 1. Silence pass must output exact 0.0 bits.
            let mut silence_buf = vec![1.0_f32; 64 * 2];
            mix.fill_interleaved(&mut silence_buf, 2);
            for &s in &silence_buf {
                assert_eq!(s.to_bits(), 0.0_f32.to_bits());
            }

            // 2. Extreme overload + NaN / Inf injection must clamp within [-ceiling, ceiling].
            let hostile_pcm = vec![
                0.0,
                500.0,
                -500.0,
                f32::NAN,
                f32::INFINITY,
                f32::NEG_INFINITY,
                1e12,
                -1e12,
                0.5,
                -0.5,
            ];
            mix.push_pcm_slice(&hostile_pcm, sr, 2);
            mix.push_pcm_slice(&hostile_pcm, 48_000, 3);
            let mut out = vec![0.0_f32; 128 * 2];
            mix.fill_interleaved(&mut out, 2);
            for &s in &out {
                assert!(s.is_finite(), "output sample must be finite at sr={sr}");
                assert!(
                    s.abs() <= ceiling + 1e-6,
                    "output sample {s} exceeded ceiling {ceiling} at sr={sr}"
                );
            }
            (
                hash_f32_slice(&out),
                mix.sanitized_sample_count(),
                mix.peak_abs_sample().to_bits(),
            )
        };

        let a = run_once();
        let b = run_once();
        assert_eq!(
            a, b,
            "boundary sample rate sr={sr} with silence/overload/NaN must be bit-exact across runs"
        );
        assert!(
            a.1 >= 6,
            "expected non-finite PCM samples to be counted as sanitized at sr={sr}"
        );
    }
}

#[test]
fn service_multilistener_spatial_priority_preemption_bit_exact_determinism() {
    let run_sim = || -> (u64, [u8; 32], u64) {
        let mut service = AudioService::headless();
        service.register_standard_ducking_presets();
        service.set_doppler_config(DopplerConfig::default());
        assert!(service.register_priority_group(
            PriorityGroupPolicy::new("impacts", 2, 0, 5)
                .with_preemption(VoicePreemptionStrategy::LowestPriorityThenFarthest)
        ));
        service.set_secondary_listener(
            1,
            AudioListenerState {
                position: Vec3::new(10.0, 0.0, 0.0),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            },
        );
        service.upsert_reverb_zone(ReverbZone::new(
            10,
            1,
            ReverbZoneShape::Sphere {
                center: Vec3::ZERO,
                inner_radius: 1.5,
                outer_radius: 12.0,
            },
            ReverbPresetParams::cavern(),
        ));

        let events = vec![
            AudioCommandEvent {
                sim_tick: 1,
                event_seq: 1,
                command: AudioCommand::ActivateMixerPreset {
                    preset: MixerSnapshotPreset::Combat,
                    transition_secs: 0.25,
                },
            },
            AudioCommandEvent::play(
                1,
                2,
                AudioPlayRequest::procedural(
                    "hit_far",
                    AudioBus::WorldSfx,
                    sample_patch("hit_far", 0.5),
                )
                .with_spatial(SpatialAudioParams::new(
                    Vec3::new(0.0, 0.0, -7.0),
                    1.0,
                    20.0,
                    AttenuationCurve::InverseDistance,
                ))
                .with_source_velocity(Vec3::new(0.0, 0.0, 12.0))
                .with_occlusion(AudioOcclusionParams::with_factor(0.45))
                .with_priority_group("impacts")
                .with_voice_priority(5),
            ),
            AudioCommandEvent::play(
                2,
                3,
                AudioPlayRequest::procedural(
                    "hit_mid",
                    AudioBus::WorldSfx,
                    sample_patch("hit_mid", 0.5),
                )
                .with_spatial(SpatialAudioParams::new(
                    Vec3::new(9.0, 0.0, 0.0),
                    1.0,
                    20.0,
                    AttenuationCurve::Linear,
                ))
                .with_priority_group("impacts")
                .with_voice_priority(5),
            ),
            AudioCommandEvent::play(
                3,
                4,
                AudioPlayRequest::procedural(
                    "hit_crit",
                    AudioBus::PlayerCritical,
                    sample_patch("hit_crit", 0.4),
                )
                .with_spatial(SpatialAudioParams::new(
                    Vec3::new(1.5, 0.0, 0.0),
                    1.0,
                    20.0,
                    AttenuationCurve::Linear,
                ))
                .with_priority_group("impacts")
                .with_voice_priority(9),
            ),
            AudioCommandEvent {
                sim_tick: 4,
                event_seq: 5,
                command: AudioCommand::TriggerBusDucking {
                    rule_name: String::from("explosion_over_bgm"),
                    hold_override_secs: Some(0.15),
                },
            },
        ];

        for tick in 1..=30_u64 {
            service.set_listener(AudioListenerState {
                position: Vec3::new((tick as f32) * 0.1, 0.0, 0.0),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
            service.advance_sim_tick(tick);
            for ev in events.iter().filter(|e| e.sim_tick == tick) {
                let _ = service.consume_command_event_ref(ev);
            }
        }

        (
            service.state_hash(),
            PieParticipant::state_hash(&service),
            service.telemetry().group_stolen_voices,
        )
    };

    let run_a = run_sim();
    let run_b = run_sim();
    assert_eq!(
        run_a, run_b,
        "full AudioService spatial + priority preemption simulation must be bit-exact across runs"
    );
    assert!(
        run_a.2 >= 1,
        "expected at least one priority group preemption steal"
    );
}
