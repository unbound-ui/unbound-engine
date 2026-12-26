use unbound_engine_audio::{
    AttenuationCurve, AudioBus, AudioBusPolicy, AudioListenerState, AudioOcclusionParams,
    AudioPlayOutcome, AudioPlayRequest, AudioRejectionReason, AudioService, BusDuckingPreset,
    DopplerConfig, Envelope, MixerSnapshotPreset, SfxPatch, SfxVoiceSpec, SpatialAudioParams,
    VoiceConcurrencyPolicy, VoicePreemptionStrategy, Waveform, compute_doppler_pitch,
    evaluate_distance_attenuation,
};
use unbound_engine_core::{
    EvictionPolicy, HashLayer, PieParticipant, SnapshotTimeline, TimeMachineError,
    TimeMachineParticipant, TimelineConfig, Vec3, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};

fn e4_patch(name: &'static str, duration_secs: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 320.0,
            end_freq_hz: 520.0,
            delay_secs: 0.0,
            duration_secs,
            gain: 0.65,
            envelope: Envelope::percussive(0.005, 0.04),
        }],
    }
}

fn spatial_req(
    cue: &str,
    pos: Vec3,
    group: &str,
    priority: i32,
    duration_secs: f32,
) -> AudioPlayRequest {
    AudioPlayRequest::procedural(cue, AudioBus::WorldSfx, e4_patch("e4_sfx", duration_secs))
        .with_spatial(SpatialAudioParams::new(
            pos,
            1.0,
            100.0,
            AttenuationCurve::InverseSquare,
        ))
        .with_priority_group(group)
        .with_voice_priority(priority)
        .with_duration_secs(duration_secs)
}

fn apply_t1_to_t2_sequence(service: &mut AudioService) {
    service.set_listener(AudioListenerState {
        position: Vec3::new(4.0, 0.0, 0.0),
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });
    service.advance_sim_tick(22);

    let req = AudioPlayRequest::procedural("shot_mid", AudioBus::WorldSfx, e4_patch("shot", 1.5))
        .with_spatial(SpatialAudioParams::new(
            Vec3::new(9.0, 0.0, 0.0),
            1.0,
            60.0,
            AttenuationCurve::Logarithmic,
        ))
        .with_source_velocity(Vec3::new(-25.0, 0.0, 0.0))
        .with_occlusion(AudioOcclusionParams {
            occlusion: 0.45,
            ..AudioOcclusionParams::clear()
        })
        .with_priority_group("combat_pool")
        .with_voice_priority(20)
        .with_duration_secs(1.5);
    let outcome = service.play(req, 22).expect("mid play should succeed");
    assert!(outcome.handle().is_some());

    assert!(
        service.trigger_bus_ducking(BusDuckingPreset::ExplosionOverBgm.name(), Some(0.25))
    );
    service.advance_sim_tick(26);
    service.set_sfx_volume(0.42);
    service.advance_sim_tick(30);
}

#[test]
fn time_machine_participant_audio_rewind_is_bit_exact() {
    let mut service = AudioService::headless();
    service.set_master_volume(0.85);
    service.set_sfx_volume(0.9);
    service.set_bus_policy(
        AudioBus::WorldSfx,
        AudioBusPolicy {
            max_polyphony: 16,
            cooldown_ms: 0,
            max_same_cue: 16,
            fade_out_ms: 15,
            pitch_jitter_ratio: 0.05,
            volume: 0.8,
        },
    );
    service.set_bus_muted(AudioBus::Ui, true);
    service.register_standard_mixer_presets();
    service.register_standard_ducking_presets();
    assert!(service.activate_mixer_preset(MixerSnapshotPreset::Underwater, 0.4));
    assert!(
        service.register_concurrency_policy(
            VoiceConcurrencyPolicy::new("combat_pool", 4, 0, 10)
                .with_preemption(VoicePreemptionStrategy::LowestPriorityThenFarthest),
        )
    );
    service.set_listener(AudioListenerState {
        position: Vec3::new(1.0, 0.0, 0.0),
        forward: Vec3::NEG_Z,
        up: Vec3::Y,
    });
    service.set_secondary_listener(
        2,
        AudioListenerState {
            position: Vec3::new(20.0, 0.0, 0.0),
            forward: Vec3::NEG_Z,
            up: Vec3::Y,
        },
    );
    service.advance_sim_tick(10);

    let first_req =
        AudioPlayRequest::procedural("initial_hum", AudioBus::WorldSfx, e4_patch("hum", 3.0))
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(6.0, 0.0, 0.0),
                1.0,
                50.0,
                AttenuationCurve::InverseSquare,
            ))
            .with_occlusion(AudioOcclusionParams {
                occlusion: 0.6,
                ..AudioOcclusionParams::clear()
            })
            .with_priority_group("combat_pool")
            .with_voice_priority(15)
            .with_duration_secs(3.0);
    let first_handle = service
        .play(first_req, 10)
        .expect("initial play should succeed")
        .handle()
        .expect("initial voice handle");
    assert!(service.voice_occlusion(first_handle.voice_id).is_some());
    assert!(service.trigger_bus_ducking(BusDuckingPreset::VoiceOverBgm.name(), Some(0.5)));
    service.advance_sim_tick(20);

    assert_eq!(service.hash_layer(), HashLayer::Animation);
    let mut timeline = SnapshotTimeline::new(
        1,
        TimelineConfig::new(10, 8, 2 * 1024 * 1024, EvictionPolicy::RingOldest, true),
    )
    .expect("valid timeline config");

    let hash_u64_t1 = service.state_hash();
    let hash_b3_t1 = <AudioService as PieParticipant>::state_hash(&service);
    let blob_t1 = service.encode_snapshot_blob();
    let kf_t1 = capture_keyframe_from_participants(20, &mut [&mut service])
        .expect("capture audio keyframe at t1");
    let _ = timeline
        .record_keyframe(kf_t1.clone())
        .expect("record keyframe at t1");

    apply_t1_to_t2_sequence(&mut service);
    let hash_u64_t2 = service.state_hash();
    let hash_b3_t2 = <AudioService as PieParticipant>::state_hash(&service);
    let blob_t2 = service.encode_snapshot_blob();
    assert_ne!(hash_b3_t1, hash_b3_t2);

    service.set_master_volume(0.1);
    service.set_bus_muted(AudioBus::WorldSfx, true);
    service.advance_sim_tick(45);
    assert_ne!(
        <AudioService as PieParticipant>::state_hash(&service),
        hash_b3_t1
    );

    let restored_world_hash = restore_keyframe_to_participants(&kf_t1, &mut [&mut service])
        .expect("restore audio keyframe at t1");
    assert_eq!(restored_world_hash, kf_t1.world_hash);
    assert_eq!(service.state_hash(), hash_u64_t1);
    assert_eq!(
        <AudioService as PieParticipant>::state_hash(&service),
        hash_b3_t1
    );
    assert_eq!(service.encode_snapshot_blob(), blob_t1);

    apply_t1_to_t2_sequence(&mut service);
    assert_eq!(service.state_hash(), hash_u64_t2);
    assert_eq!(
        <AudioService as PieParticipant>::state_hash(&service),
        hash_b3_t2
    );
    assert_eq!(service.encode_snapshot_blob(), blob_t2);

    let mut bad_magic = blob_t1.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        service.decode_snapshot_blob(&bad_magic),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));

    let truncated = &blob_t1[..blob_t1.len() / 2];
    assert!(matches!(
        service.decode_snapshot_blob(truncated),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));

    let mut trailing = blob_t1;
    trailing.push(0xAA);
    assert!(matches!(
        service.decode_snapshot_blob(&trailing),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));
}

#[test]
fn high_concurrency_voice_preemption_strategies_are_deterministic() {
    let run_burst = |strategy: VoicePreemptionStrategy| -> (Vec<u64>, u64, Vec<u8>) {
        let mut service = AudioService::headless();
        service.set_bus_policy(
            AudioBus::WorldSfx,
            AudioBusPolicy {
                max_polyphony: 32,
                cooldown_ms: 0,
                max_same_cue: 32,
                fade_out_ms: 10,
                pitch_jitter_ratio: 0.0,
                volume: 1.0,
            },
        );
        service.set_listener(AudioListenerState::default());
        assert!(service.register_concurrency_policy(
            VoiceConcurrencyPolicy::new("burst", 4, 0, 10).with_preemption(strategy),
        ));

        for idx in 0_u32..32 {
            let tick = u64::from(idx) + 1;
            let dist = ((idx * 17) % 40) as f32 + 2.0;
            let prio = ((idx * 7) % 5) as i32 * 10;
            let req = spatial_req(
                &format!("burst_{idx}"),
                Vec3::new(dist, 0.0, 0.0),
                "burst",
                prio,
                5.0,
            );
            let _ = service.play(req, tick).expect("burst play must not error");
        }

        let active_ids: Vec<u64> = service
            .priority_group_controller()
            .ordered_voices_in_group("burst")
            .into_iter()
            .map(|voice| voice.voice_id)
            .collect();
        assert_eq!(active_ids.len(), 4);
        (
            active_ids,
            service.state_hash(),
            service.encode_snapshot_blob(),
        )
    };

    for strategy in [
        VoicePreemptionStrategy::LowestPriority,
        VoicePreemptionStrategy::Oldest,
        VoicePreemptionStrategy::Farthest,
        VoicePreemptionStrategy::LowestPriorityThenFarthest,
    ] {
        let run_a = run_burst(strategy);
        let run_b = run_burst(strategy);
        assert_eq!(run_a, run_b);
    }

    let mut farthest_service = AudioService::headless();
    farthest_service.set_bus_policy(
        AudioBus::WorldSfx,
        AudioBusPolicy {
            max_polyphony: 16,
            cooldown_ms: 0,
            max_same_cue: 16,
            fade_out_ms: 10,
            pitch_jitter_ratio: 0.0,
            volume: 1.0,
        },
    );
    farthest_service.set_listener(AudioListenerState::default());
    assert!(
        farthest_service.register_concurrency_policy(
            VoiceConcurrencyPolicy::new("far_pool", 2, 2, 10)
                .with_preemption(VoicePreemptionStrategy::Farthest),
        )
    );

    let v1 = farthest_service
        .play(
            spatial_req("near", Vec3::new(5.0, 0.0, 0.0), "far_pool", 10, 5.0),
            10,
        )
        .expect("v1")
        .handle()
        .expect("v1 handle");
    let cooldown_reject = farthest_service
        .play(
            spatial_req("cd_hit", Vec3::new(4.0, 0.0, 0.0), "far_pool", 10, 5.0),
            11,
        )
        .expect("cooldown check");
    assert_eq!(
        cooldown_reject,
        AudioPlayOutcome::Skipped(AudioRejectionReason::PriorityGroupCooldown)
    );

    let v2 = farthest_service
        .play(
            spatial_req("far", Vec3::new(30.0, 0.0, 0.0), "far_pool", 10, 5.0),
            12,
        )
        .expect("v2")
        .handle()
        .expect("v2 handle");

    let too_far = farthest_service
        .play(
            spatial_req("too_far", Vec3::new(45.0, 0.0, 0.0), "far_pool", 10, 5.0),
            14,
        )
        .expect("too_far check");
    assert_eq!(
        too_far,
        AudioPlayOutcome::Skipped(AudioRejectionReason::PriorityGroupFull)
    );

    let v3 = farthest_service
        .play(
            spatial_req("closer", Vec3::new(12.0, 0.0, 0.0), "far_pool", 10, 5.0),
            16,
        )
        .expect("v3")
        .handle()
        .expect("v3 handle");

    assert!(
        farthest_service
            .active_voice_snapshot(v1.voice_id)
            .is_some()
    );
    assert!(
        farthest_service
            .active_voice_snapshot(v2.voice_id)
            .is_none()
    );
    assert!(
        farthest_service
            .active_voice_snapshot(v3.voice_id)
            .is_some()
    );
}

#[test]
fn doppler_and_attenuation_curve_edge_cases_are_finite_and_guarded() {
    let curves = [
        AttenuationCurve::Linear,
        AttenuationCurve::Logarithmic,
        AttenuationCurve::InverseSquare,
    ];

    for curve in curves {
        assert_eq!(
            evaluate_distance_attenuation(0.0, 2.0, 50.0, curve, 1.0),
            1.0
        );
        assert_eq!(
            evaluate_distance_attenuation(-10.0, 2.0, 50.0, curve, 1.0),
            1.0
        );
        assert_eq!(
            evaluate_distance_attenuation(50.0, 2.0, 50.0, curve, 1.0),
            0.0
        );
        assert_eq!(
            evaluate_distance_attenuation(f32::MAX, 2.0, 50.0, curve, 1.0),
            0.0
        );
        assert_eq!(
            evaluate_distance_attenuation(f32::NAN, 2.0, 50.0, curve, 1.0),
            0.0
        );
        assert_eq!(
            evaluate_distance_attenuation(f32::INFINITY, 2.0, 50.0, curve, 1.0),
            0.0
        );
        assert_eq!(
            evaluate_distance_attenuation(f32::NEG_INFINITY, 2.0, 50.0, curve, 1.0),
            0.0
        );

        let g_near = evaluate_distance_attenuation(6.0, 2.0, 50.0, curve, 1.0);
        let g_mid = evaluate_distance_attenuation(20.0, 2.0, 50.0, curve, 1.0);
        let g_far = evaluate_distance_attenuation(40.0, 2.0, 50.0, curve, 1.0);
        assert!(g_near.is_finite() && g_mid.is_finite() && g_far.is_finite());
        assert!(g_near > g_mid && g_mid > g_far && g_far > 0.0);
    }

    let cfg = DopplerConfig::default();
    let approaching = compute_doppler_pitch(
        Vec3::new(20.0, 0.0, 0.0),
        Vec3::new(-60.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        cfg,
    );
    assert!(approaching.pitch_scale > 1.0 && approaching.pitch_scale.is_finite());

    let receding = compute_doppler_pitch(
        Vec3::new(20.0, 0.0, 0.0),
        Vec3::new(60.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        cfg,
    );
    assert!(receding.pitch_scale < 1.0 && receding.pitch_scale.is_finite());

    let zero_dist = compute_doppler_pitch(
        Vec3::new(5.0, 5.0, 5.0),
        Vec3::new(100.0, 0.0, 0.0),
        Vec3::new(5.0, 5.0, 5.0),
        Vec3::new(-100.0, 0.0, 0.0),
        cfg,
    );
    assert_eq!(zero_dist.pitch_scale, 1.0);

    let supersonic = compute_doppler_pitch(
        Vec3::new(10.0, 0.0, 0.0),
        Vec3::new(-1000.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        cfg,
    );
    assert!(supersonic.singularity_clamped);
    assert_eq!(supersonic.pitch_scale, cfg.max_pitch);

    let malformed = compute_doppler_pitch(
        Vec3::new(f32::NAN, f32::INFINITY, 0.0),
        Vec3::new(f32::NEG_INFINITY, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        DopplerConfig {
            enabled: true,
            speed_of_sound_mps: f32::NAN,
            doppler_factor: f32::INFINITY,
            min_pitch: -1.0,
            max_pitch: f32::NAN,
        },
    );
    assert!(malformed.sanitized);
    assert_eq!(malformed.pitch_scale, 1.0);
}
