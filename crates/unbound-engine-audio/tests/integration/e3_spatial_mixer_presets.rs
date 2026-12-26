use unbound_engine_audio::{
    AttenuationCurve, AudioBus, AudioCommand, AudioCommandEvent, AudioError, AudioListenerState,
    AudioPlayOutcome, AudioPlayRequest, AudioService, BusDuckingController, BusDuckingPreset,
    BusDuckingRule, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ, Envelope, MixerSnapshot, MixerSnapshotPreset,
    OcclusionPreset, PriorityGroupPolicy, ReverbPresetParams, ReverbZone, ReverbZoneShape,
    SfxPatch, SfxVoiceSpec, SpatialAttenuationPreset, SpatialAudioParams, Waveform,
};
use unbound_engine_core::{PieParticipant, Vec3};

fn e3_patch(name: &'static str, duration_secs: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 330.0,
            end_freq_hz: 440.0,
            delay_secs: 0.0,
            duration_secs,
            gain: 0.6,
            envelope: Envelope::percussive(0.005, 0.03),
        }],
    }
}

#[test]
fn e3_mixer_snapshot_presets_smooth_transition_and_priority_stacking() {
    let mut service = AudioService::headless();
    service.register_standard_mixer_presets();
    assert_eq!(
        service.snapshot_blender().snapshot_count(),
        MixerSnapshotPreset::ALL.len()
    );

    let pause_snap = MixerSnapshot::from_preset(MixerSnapshotPreset::Pause);
    assert_eq!(pause_snap.name, "pause");
    assert_eq!(pause_snap.priority, 20);

    assert!(service.activate_mixer_preset(MixerSnapshotPreset::Gameplay, 0.0));
    assert_eq!(service.active_bus_snapshot_name(), Some("gameplay"));

    assert!(service.activate_mixer_preset(MixerSnapshotPreset::Pause, 0.5));
    assert!(service.is_bus_snapshot_transitioning());
    assert_eq!(service.active_bus_snapshot_name(), Some("pause"));

    service.advance_sim_tick(0);
    let mut prev_bgm_gain = service.bus_snapshot_state(AudioBus::BgmAmbience).gain;
    let mut prev_bgm_lpf = service
        .bus_snapshot_state(AudioBus::BgmAmbience)
        .lowpass_cutoff_hz;

    for tick in 1..=35 {
        service.advance_sim_tick(tick);
        let cur = service.bus_snapshot_state(AudioBus::BgmAmbience);
        assert!(cur.gain <= prev_bgm_gain + 1e-5);
        assert!(cur.lowpass_cutoff_hz <= prev_bgm_lpf + 1e-2);
        prev_bgm_gain = cur.gain;
        prev_bgm_lpf = cur.lowpass_cutoff_hz;
    }

    assert!(!service.is_bus_snapshot_transitioning());
    let paused_bgm = service.bus_snapshot_state(AudioBus::BgmAmbience);
    assert!((paused_bgm.gain - 0.35).abs() < 1e-4);
    assert!((paused_bgm.lowpass_cutoff_hz - 2_400.0).abs() < 1.0);
    let paused_ui = service.bus_snapshot_state(AudioBus::Ui);
    assert!((paused_ui.gain - 1.0).abs() < 1e-4);
    assert!((paused_ui.lowpass_cutoff_hz - DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ).abs() < 1.0);

    let _ = service
        .consume_command_event(AudioCommandEvent {
            sim_tick: 36,
            event_seq: 1,
            command: AudioCommand::ActivateMixerPreset {
                preset: MixerSnapshotPreset::Underwater,
                transition_secs: 0.25,
            },
        })
        .expect("activate underwater preset should succeed");
    assert_eq!(service.active_bus_snapshot_name(), Some("underwater"));
    for tick in 37..=60 {
        service.advance_sim_tick(tick);
    }
    let underwater_sfx = service.bus_snapshot_state(AudioBus::WorldSfx);
    assert!((underwater_sfx.lowpass_cutoff_hz - 650.0).abs() < 1.0);
    assert!((underwater_sfx.gain - 0.55).abs() < 1e-4);

    let _ = service
        .consume_command_event(AudioCommandEvent {
            sim_tick: 61,
            event_seq: 1,
            command: AudioCommand::DeactivateMixerPreset {
                preset: MixerSnapshotPreset::Underwater,
                transition_secs: 0.25,
            },
        })
        .expect("deactivate underwater preset should succeed");
    assert_eq!(service.active_bus_snapshot_name(), Some("pause"));
    for tick in 62..=85 {
        service.advance_sim_tick(tick);
    }
    assert!((service.bus_snapshot_state(AudioBus::BgmAmbience).gain - 0.35).abs() < 1e-4);

    assert!(service.deactivate_mixer_preset(MixerSnapshotPreset::Pause, 0.25));
    assert_eq!(service.active_bus_snapshot_name(), Some("gameplay"));
    for tick in 86..=110 {
        service.advance_sim_tick(tick);
    }
    assert!((service.bus_snapshot_state(AudioBus::BgmAmbience).gain - 0.85).abs() < 1e-4);
}

#[test]
fn e3_bus_ducking_voice_and_explosion_deterministic_attack_hold_release() {
    let mut service = AudioService::headless();
    service.register_standard_ducking_presets();
    assert_eq!(
        service.ducking_controller().rule_count(),
        BusDuckingPreset::ALL.len()
    );

    service.advance_sim_tick(0);
    let baseline_bgm = service.bus_ducking_state(AudioBus::BgmAmbience);
    assert!(!baseline_bgm.is_ducked);
    assert!((baseline_bgm.gain_multiplier - 1.0).abs() < 1e-6);

    let vo_outcome = service
        .play(
            AudioPlayRequest::procedural(
                "vo_intro_01",
                AudioBus::PlayerCritical,
                e3_patch("vo", 0.4),
            ),
            1,
        )
        .expect("voice playback should succeed");
    assert!(vo_outcome.handle().is_some());

    for tick in 2..=8 {
        service.advance_sim_tick(tick);
    }
    let ducked_vo = service.bus_ducking_state(AudioBus::BgmAmbience);
    assert!(ducked_vo.is_ducked);
    assert!(
        (ducked_vo.gain_multiplier - 0.30).abs() < 1e-3,
        "voice over bgm should reach 0.30 duck gain, got {}",
        ducked_vo.gain_multiplier
    );

    let bgm_during_vo = service
        .play(
            AudioPlayRequest::procedural("bgm_theme", AudioBus::BgmAmbience, e3_patch("bgm", 0.5)),
            9,
        )
        .expect("bgm playback should succeed")
        .handle()
        .expect("bgm should be admitted");
    let expected_vo_bgm_gain = 0.8 * 0.85 * 0.30;
    assert!(
        (bgm_during_vo.effective_gain - expected_vo_bgm_gain).abs() < 0.02,
        "bgm gain during voice ducking should reflect 0.30 multiplier, got {}",
        bgm_during_vo.effective_gain
    );

    for tick in 10..=90 {
        service.advance_sim_tick(tick);
    }
    let recovered = service.bus_ducking_state(AudioBus::BgmAmbience);
    assert!(!recovered.is_ducked);
    assert!((recovered.gain_multiplier - 1.0).abs() < 1e-5);

    let exp_outcome = service
        .play(
            AudioPlayRequest::procedural(
                "explosion_mine",
                AudioBus::WorldSfx,
                e3_patch("boom", 0.3),
            ),
            91,
        )
        .expect("explosion playback should succeed");
    assert!(exp_outcome.handle().is_some());

    for tick in 92..=96 {
        service.advance_sim_tick(tick);
    }
    let ducked_exp = service.bus_ducking_state(AudioBus::BgmAmbience);
    assert!(ducked_exp.is_ducked);
    assert!((ducked_exp.gain_multiplier - 0.20).abs() < 1e-3);
    assert!(
        (ducked_exp.lowpass_cutoff_hz - 1_800.0).abs() < 5.0,
        "explosion ducking should lower bgm lpf to ~1800Hz, got {}",
        ducked_exp.lowpass_cutoff_hz
    );

    let bgm_during_exp = service
        .play(
            AudioPlayRequest::procedural(
                "bgm_combat",
                AudioBus::BgmAmbience,
                e3_patch("bgm2", 0.5),
            ),
            97,
        )
        .expect("bgm playback during explosion should succeed")
        .handle()
        .expect("bgm should be admitted");
    assert!(bgm_during_exp.suggested_lpf_cutoff_hz <= 1_810.0);
    assert!(bgm_during_exp.effective_gain < 0.2);

    let malformed_rule = BusDuckingRule::new(
        "malformed_duck",
        AudioBus::Ui,
        AudioBus::BgmAmbience,
        f32::NAN,
        -1.0,
        f32::INFINITY,
        f32::NAN,
    )
    .with_lowpass_hz(f32::NAN);
    assert!(service.register_ducking_rule(malformed_rule));
    assert!(service.trigger_bus_ducking("malformed_duck", Some(f32::NAN)));
    assert!(service.telemetry().sanitized_input_count >= 2);

    let mut standalone = BusDuckingController::new();
    standalone.register_standard_presets();
    assert!(standalone.trigger_rule(BusDuckingPreset::ExplosionOverBgm.name(), Some(0.2)));
    let _ = standalone.step(0.05);
    let encoded = standalone.encode_deterministic_bytes();
    let decoded =
        BusDuckingController::decode_deterministic_bytes(&encoded).expect("ducking codec decode");
    assert_eq!(standalone.state_hash(), decoded.state_hash());
    assert_eq!(standalone.blake3_hash(), decoded.blake3_hash());
}

#[test]
fn e3_spatial_attenuation_presets_and_occlusion_presets_deterministic() {
    let linear_near = SpatialAttenuationPreset::LinearClose.evaluate_gain(3.0);
    let linear_far = SpatialAttenuationPreset::LinearClose.evaluate_gain(9.0);
    assert!(linear_near > linear_far && linear_far > 0.0);
    assert_eq!(
        SpatialAttenuationPreset::LinearClose.evaluate_gain(12.0),
        0.0
    );

    let log_near = SpatialAttenuationPreset::LogarithmicVoice.evaluate_gain(4.0);
    let log_far = SpatialAttenuationPreset::LogarithmicVoice.evaluate_gain(16.0);
    assert!(log_near > log_far && log_far > 0.0);

    let gentle_rolloff = SpatialAttenuationPreset::CustomRolloff {
        curve: AttenuationCurve::LogarithmicCutoff,
        min_distance: 1.0,
        max_distance: 30.0,
        rolloff: 0.5,
    };
    let steep_rolloff = SpatialAttenuationPreset::CustomRolloff {
        curve: AttenuationCurve::LogarithmicCutoff,
        min_distance: 1.0,
        max_distance: 30.0,
        rolloff: 4.0,
    };
    assert!(
        gentle_rolloff.evaluate_gain(10.0) > steep_rolloff.evaluate_gain(10.0),
        "higher custom rolloff must attenuate faster"
    );

    let mut service = AudioService::headless();
    service.set_listener(AudioListenerState::default());

    let clear_handle = service
        .play(
            AudioPlayRequest::procedural("step_clear", AudioBus::WorldSfx, e3_patch("s1", 0.3))
                .with_attenuation_preset(
                    Vec3::new(5.0, 0.0, 0.0),
                    SpatialAttenuationPreset::InverseCombatSfx,
                )
                .with_occlusion_preset(OcclusionPreset::Clear),
            1,
        )
        .expect("clear spatial play")
        .handle()
        .expect("clear handle");

    let wood_handle = service
        .play(
            AudioPlayRequest::procedural("step_wood", AudioBus::WorldSfx, e3_patch("s2", 0.3))
                .with_attenuation_preset(
                    Vec3::new(5.0, 0.0, 0.0),
                    SpatialAttenuationPreset::InverseCombatSfx,
                )
                .with_occlusion_preset(OcclusionPreset::WoodDoor),
            2,
        )
        .expect("wood spatial play")
        .handle()
        .expect("wood handle");

    let concrete_handle = service
        .play(
            AudioPlayRequest::procedural("step_concrete", AudioBus::WorldSfx, e3_patch("s3", 0.3))
                .with_attenuation_preset(
                    Vec3::new(5.0, 0.0, 0.0),
                    SpatialAttenuationPreset::InverseCombatSfx,
                )
                .with_occlusion_preset(OcclusionPreset::ConcreteWall),
            3,
        )
        .expect("concrete spatial play")
        .handle()
        .expect("concrete handle");

    let metal_handle = service
        .play(
            AudioPlayRequest::procedural("step_metal", AudioBus::WorldSfx, e3_patch("s4", 0.3))
                .with_attenuation_preset(
                    Vec3::new(5.0, 0.0, 0.0),
                    SpatialAttenuationPreset::InverseCombatSfx,
                )
                .with_occlusion_preset(OcclusionPreset::HeavyMetal),
            4,
        )
        .expect("metal spatial play")
        .handle()
        .expect("metal handle");

    assert!(clear_handle.effective_gain > wood_handle.effective_gain);
    assert!(wood_handle.effective_gain > concrete_handle.effective_gain);
    assert!(concrete_handle.effective_gain > metal_handle.effective_gain);
    assert!(clear_handle.suggested_lpf_cutoff_hz > wood_handle.suggested_lpf_cutoff_hz);
    assert!(wood_handle.suggested_lpf_cutoff_hz > concrete_handle.suggested_lpf_cutoff_hz);
    assert!(concrete_handle.suggested_lpf_cutoff_hz > metal_handle.suggested_lpf_cutoff_hz);

    for preset in OcclusionPreset::ALL {
        let g = preset.evaluate_gain_scale();
        let lpf = preset.evaluate_lpf_cutoff_hz();
        assert!(g.is_finite() && (0.0..=1.0).contains(&g));
        assert!(lpf.is_finite() && (120.0..=DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ).contains(&lpf));
        assert!(!preset.as_str().is_empty());
    }

    let culled = service
        .play(
            AudioPlayRequest::procedural("too_far", AudioBus::WorldSfx, e3_patch("far", 0.2))
                .with_attenuation_preset(
                    Vec3::new(50.0, 0.0, 0.0),
                    SpatialAttenuationPreset::LinearClose,
                ),
            5,
        )
        .expect("distant play should return skipped");
    assert!(matches!(culled, AudioPlayOutcome::Skipped(_)));
}

#[test]
fn e3_time_machine_snapshot_serialization_rollback_and_pie_hash() {
    let mut service = AudioService::headless();
    service.register_standard_mixer_presets();
    service.register_standard_ducking_presets();
    assert!(service.register_priority_group(PriorityGroupPolicy::new("combat_sfx", 4, 1, 10)));
    assert!(service.upsert_reverb_zone(ReverbZone {
        zone_id: 7,
        priority: 5,
        enabled: true,
        shape: ReverbZoneShape::Sphere {
            center: Vec3::ZERO,
            inner_radius: 2.0,
            outer_radius: 15.0,
        },
        params: ReverbPresetParams::cavern(),
    }));

    service.advance_sim_tick(0);
    assert!(service.activate_mixer_preset(MixerSnapshotPreset::Underwater, 0.6));
    let voice_handle = service
        .play(
            AudioPlayRequest::procedural(
                "explosion_bridge",
                AudioBus::WorldSfx,
                e3_patch("bridge_boom", 2.0),
            )
            .with_attenuation_preset(
                Vec3::new(6.0, 0.0, 0.0),
                SpatialAttenuationPreset::CustomRolloff {
                    curve: AttenuationCurve::Exponential,
                    min_distance: 1.5,
                    max_distance: 40.0,
                    rolloff: 1.75,
                },
            )
            .with_occlusion_preset(OcclusionPreset::WoodDoor)
            .with_priority_group("combat_sfx")
            .with_voice_priority(50),
            1,
        )
        .expect("mid-sim play should succeed")
        .handle()
        .expect("voice should be admitted");

    for tick in 2..=10 {
        service.advance_sim_tick(tick);
    }

    assert!(service.is_bus_snapshot_transitioning());
    assert!(service.ducking_controller().is_ducking_active());
    assert_eq!(service.active_voices(), 1);
    let captured_voice = service
        .active_voice_snapshot(voice_handle.voice_id)
        .expect("active voice snapshot must exist");
    assert!((captured_voice.occlusion_factor - 0.65).abs() < 1e-4);
    assert!(captured_voice.spatial_attenuation_gain > 0.0);

    let target_u64_hash = service.state_hash();
    let target_blake3_hash = service.deterministic_blake3_hash();
    let target_snap_hash = service.snapshot_state_hash();
    let target_duck_hash = service.ducking_state_hash();
    let bytes = service.export_time_machine_bytes();
    assert!(!bytes.is_empty());

    {
        let participant: &mut dyn PieParticipant = &mut service;
        participant.capture_pie_snapshot();
    }

    assert!(service.activate_mixer_preset(MixerSnapshotPreset::Cutscene, 0.2));
    let _ = service
        .play(
            AudioPlayRequest::procedural("vo_extra", AudioBus::PlayerCritical, e3_patch("vo", 1.5))
                .with_spatial(
                    SpatialAudioParams::new(
                        Vec3::new(2.0, 0.0, 0.0),
                        1.0,
                        20.0,
                        AttenuationCurve::Linear,
                    )
                    .with_rolloff(2.0),
                ),
            11,
        )
        .expect("extra play should succeed");
    for tick in 12..=25 {
        service.advance_sim_tick(tick);
    }

    assert_ne!(service.state_hash(), target_u64_hash);
    assert_ne!(service.deterministic_blake3_hash(), target_blake3_hash);

    {
        let participant: &mut dyn PieParticipant = &mut service;
        participant.restore_pie_snapshot();
    }
    assert_eq!(service.state_hash(), target_u64_hash);
    assert_eq!(service.deterministic_blake3_hash(), target_blake3_hash);
    assert_eq!(service.snapshot_state_hash(), target_snap_hash);
    assert_eq!(service.ducking_state_hash(), target_duck_hash);
    assert_eq!(
        service.active_voice_snapshot(voice_handle.voice_id),
        Some(captured_voice.clone())
    );

    let mut fresh_service = AudioService::headless();
    fresh_service
        .import_time_machine_bytes(&bytes)
        .expect("time machine import into fresh service must succeed");
    assert_eq!(fresh_service.state_hash(), target_u64_hash);
    assert_eq!(
        fresh_service.deterministic_blake3_hash(),
        target_blake3_hash
    );
    assert_eq!(
        fresh_service.active_voice_snapshot(voice_handle.voice_id),
        Some(captured_voice)
    );

    for tick in 11..=30 {
        service.advance_sim_tick(tick);
        fresh_service.advance_sim_tick(tick);
    }
    assert_eq!(service.state_hash(), fresh_service.state_hash());
    assert_eq!(
        service.deterministic_blake3_hash(),
        fresh_service.deterministic_blake3_hash()
    );

    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        fresh_service.import_time_machine_bytes(&bad_magic),
        Err(AudioError::InvalidSnapshot { .. })
    ));

    let truncated = &bytes[..bytes.len() / 2];
    assert!(matches!(
        fresh_service.import_time_machine_bytes(truncated),
        Err(AudioError::InvalidSnapshot { .. })
    ));

    let mut trailing = bytes;
    trailing.push(0xAA);
    assert!(matches!(
        fresh_service.import_time_machine_bytes(&trailing),
        Err(AudioError::InvalidSnapshot { .. })
    ));
}

#[cfg(feature = "audio-output")]
#[test]
fn e3_kira_mock_pipeline_mixer_presets_ducking_and_occlusion() {
    use unbound_engine_audio::{AudioBackendKind, AudioDriver, AudioServiceConfig};

    let run_once = || {
        let mut config = AudioServiceConfig::headless();
        config.driver = AudioDriver::KiraMock;
        let mut service = AudioService::new(config);
        assert_eq!(service.backend_kind(), AudioBackendKind::KiraMock);
        service.register_standard_mixer_presets();
        service.register_standard_ducking_presets();
        service.advance_sim_tick(0);

        assert!(service.activate_mixer_preset(MixerSnapshotPreset::Underwater, 0.2));
        let exp = service
            .play(
                AudioPlayRequest::procedural(
                    "explosion_sub",
                    AudioBus::WorldSfx,
                    e3_patch("sub_boom", 0.25),
                )
                .with_attenuation_preset(
                    Vec3::new(4.0, 0.0, 0.0),
                    SpatialAttenuationPreset::ExplosionFar,
                )
                .with_occlusion_preset(OcclusionPreset::UnderwaterMuffled),
                1,
            )
            .expect("kira mock play should succeed")
            .handle()
            .expect("kira mock handle");
        assert!(exp.effective_gain > 0.0);
        assert!(exp.suggested_lpf_cutoff_hz < DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ);

        for tick in 2..=12 {
            service.advance_sim_tick(tick);
        }
        (
            service.state_hash(),
            service.deterministic_blake3_hash(),
            service.export_time_machine_bytes(),
        )
    };

    let (h1, b1, bytes1) = run_once();
    let (h2, b2, bytes2) = run_once();
    assert_eq!(h1, h2);
    assert_eq!(b1, b2);
    assert_eq!(bytes1, bytes2);
}
