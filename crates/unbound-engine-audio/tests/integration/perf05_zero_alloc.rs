use unbound_engine_audio::{
    AudioBus, AudioListenerState, AudioObstacleSample, AudioOcclusionParams, AudioPlayRequest,
    AudioService, BusDuckingController, Envelope, PriorityGroupPolicy, ReverbPresetParams,
    ReverbZone, ReverbZoneBounds, ReverbZoneEntry, ReverbZoneMixer, ReverbZoneShape, SfxPatch,
    SfxVoiceSpec, VoicePriorityGroupController, Waveform, evaluate_reverb_zones,
    evaluate_reverb_zones_with_scratch,
};
use unbound_engine_core::Vec3;

use crate::measure_thread_allocations;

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
fn perf05_ducking_step_and_trigger_zero_alloc_and_bit_exact() {
    let run_once = || {
        let mut controller = BusDuckingController::new();
        controller.register_standard_presets();
        assert_eq!(
            controller.trigger_for_playback(AudioBus::PlayerCritical, "vo_briefing_01"),
            2
        );
        assert_eq!(
            controller.trigger_for_playback(AudioBus::WorldSfx, "explosion_barrel"),
            1
        );
        let _ = controller.step(1.0 / 60.0);

        let allocs = measure_thread_allocations(|| {
            for tick in 0..120 {
                if tick % 30 == 0 {
                    let _ =
                        controller.trigger_for_playback(AudioBus::PlayerCritical, "vo_briefing_01");
                    let _ = controller.trigger_rule("explosion_over_bgm", Some(0.2));
                }
                let _ = controller.step(1.0 / 60.0);
                let states_map = controller.current_states();
                for bus in AudioBus::ALL {
                    let from_map = states_map.get(&bus).copied().unwrap_or_default();
                    let from_array = controller.bus_states()[bus.priority() as usize];
                    assert_eq!(controller.bus_state(bus), from_map);
                    assert_eq!(controller.bus_state(bus), from_array);
                }
            }
        });
        assert_eq!(
            allocs, 0,
            "ducking steady-state step and trigger must perform zero heap allocations"
        );
        (controller.state_hash(), controller.blake3_hash())
    };

    let (h1, b1) = run_once();
    let (h2, b2) = run_once();
    assert_eq!(h1, h2);
    assert_eq!(b1, b2);
}

#[test]
fn perf05_reverb_zone_mixer_step_and_evaluate_zero_alloc_and_bit_exact() {
    let build_mixer = || {
        let mut mixer = ReverbZoneMixer::default();
        assert!(mixer.upsert_zone(ReverbZoneEntry::new(
            10,
            1,
            ReverbZoneBounds::aabb(Vec3::new(-6.0, -4.0, -6.0), Vec3::new(6.0, 4.0, 6.0), 4.0),
            ReverbPresetParams::small_room(),
        )));
        assert!(mixer.upsert_zone(ReverbZoneEntry::new(
            20,
            2,
            ReverbZoneBounds::sphere(Vec3::new(2.0, 0.0, 0.0), 2.0, 6.0),
            ReverbPresetParams::hall(),
        )));
        assert!(mixer.upsert_zone(ReverbZoneEntry::new(
            30,
            2,
            ReverbZoneBounds::sphere(Vec3::new(-1.0, 0.0, 0.0), 1.5, 5.0),
            ReverbPresetParams::cavern(),
        )));
        mixer
    };

    let mut mixer_a = build_mixer();
    let mut mixer_b = build_mixer();
    assert_eq!(mixer_a, mixer_b);

    let _ = mixer_a.step(Vec3::new(0.5, 0.0, 0.0), 1.0 / 60.0);
    let _ = mixer_b.step(Vec3::new(0.5, 0.0, 0.0), 1.0 / 60.0);
    assert_eq!(mixer_a, mixer_b);

    let mut scratch = Vec::with_capacity(8);
    let _ = mixer_a.evaluate_at_with_scratch(Vec3::new(0.5, 0.0, 0.0), &mut scratch);

    let allocs = measure_thread_allocations(|| {
        for i in 0..120 {
            let x = -4.0 + (i as f32) * 0.08;
            let pos = Vec3::new(x, 0.0, 0.0);
            let s1 = mixer_a.step(pos, 1.0 / 60.0);
            let s2 = mixer_b.step(pos, 1.0 / 60.0);
            assert_eq!(s1, s2);
            let eval_scratch = mixer_a.evaluate_at_with_scratch(pos, &mut scratch);
            assert_eq!(eval_scratch.params, mixer_a.target());
        }
    });
    assert_eq!(
        allocs, 0,
        "reverb zone mixer steady-state step and evaluate_at_with_scratch must be zero-alloc"
    );
    assert_eq!(mixer_a.state_hash_blake3(), mixer_b.state_hash_blake3());

    let mut fresh_mixer = build_mixer();
    let probe = Vec3::new(1.0, 0.0, 0.0);
    assert_eq!(
        fresh_mixer.evaluate_at(probe),
        fresh_mixer.evaluate_at_mut(probe)
    );
}

#[test]
fn perf05_priority_group_reap_expired_discard_zero_alloc_and_parity() {
    let build_ctrl = || {
        let mut ctrl = VoicePriorityGroupController::new();
        assert!(ctrl.register_group(PriorityGroupPolicy::new("sfx_impacts", 8, 0, 5)));
        for id in 1..=6_u64 {
            let _ = ctrl.try_allocate(id, "sfx_impacts", Some(5), 1, Some(10 + id));
        }
        ctrl
    };

    let mut ctrl_discard = build_ctrl();
    let mut ctrl_collect = build_ctrl();

    let allocs = measure_thread_allocations(|| {
        let reaped_none = ctrl_discard.reap_expired_discard(5);
        assert_eq!(reaped_none, 0);
        let reaped_some = ctrl_discard.reap_expired_discard(14);
        assert_eq!(reaped_some, 3);
    });
    assert_eq!(
        allocs, 0,
        "reap_expired_discard must perform zero heap allocations"
    );

    assert_eq!(ctrl_collect.reap_expired(5).len(), 0);
    assert_eq!(ctrl_collect.reap_expired(14).len(), 3);
    assert_eq!(ctrl_discard.state_hash_u64(), ctrl_collect.state_hash_u64());
}

#[test]
fn perf05_audio_service_advance_sim_tick_zero_alloc_and_determinism() {
    let setup_service = || {
        let mut service = AudioService::headless();
        service.register_standard_ducking_presets();
        assert!(service.register_priority_group(PriorityGroupPolicy::new("combat", 8, 0, 5)));
        service.upsert_reverb_zone(ReverbZone::new(
            1,
            1,
            ReverbZoneShape::Sphere {
                center: Vec3::ZERO,
                inner_radius: 2.0,
                outer_radius: 10.0,
            },
            ReverbPresetParams::small_room(),
        ));
        service.upsert_reverb_zone(ReverbZone::new(
            2,
            2,
            ReverbZoneShape::Sphere {
                center: Vec3::new(3.0, 0.0, 0.0),
                inner_radius: 1.5,
                outer_radius: 8.0,
            },
            ReverbPresetParams::hall(),
        ));

        let voice_a = service
            .play(
                AudioPlayRequest::procedural(
                    "vo_status",
                    AudioBus::PlayerCritical,
                    sample_patch("vo", 4.0),
                )
                .with_priority_group("combat")
                .with_occlusion(AudioOcclusionParams::with_factor(0.4)),
                1,
            )
            .expect("play vo_status")
            .handle()
            .expect("vo_status handle")
            .voice_id;
        let voice_b = service
            .play(
                AudioPlayRequest::procedural(
                    "explosion_nearby",
                    AudioBus::WorldSfx,
                    sample_patch("exp", 4.0),
                )
                .with_priority_group("combat")
                .with_occlusion(AudioOcclusionParams::with_factor(0.6)),
                1,
            )
            .expect("play explosion")
            .handle()
            .expect("explosion handle")
            .voice_id;

        let obstacles = [AudioObstacleSample::new(0.55, 0.25)];
        assert!(
            service
                .set_voice_obstacles(
                    voice_a,
                    &obstacles,
                    Some(AudioOcclusionParams::with_factor(0.4)),
                )
                .is_some()
        );
        assert!(
            service
                .set_voice_obstacles(
                    voice_b,
                    &obstacles,
                    Some(AudioOcclusionParams::with_factor(0.6)),
                )
                .is_some()
        );

        service.advance_sim_tick(2);
        service.advance_sim_tick(3);
        service
    };

    let mut svc_a = setup_service();
    let mut svc_b = setup_service();

    let allocs = measure_thread_allocations(|| {
        for tick in 4..=64_u64 {
            let pos = Vec3::new((tick as f32) * 0.05, 0.0, 0.0);
            svc_a.set_listener(AudioListenerState {
                position: pos,
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
            svc_b.set_listener(AudioListenerState {
                position: pos,
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
            svc_a.advance_sim_tick(tick);
            svc_b.advance_sim_tick(tick);
        }
    });
    assert_eq!(
        allocs, 0,
        "AudioService::advance_sim_tick steady-state must perform zero heap allocations"
    );
    assert_eq!(svc_a.state_hash(), svc_b.state_hash());

    let zones = [
        ReverbZone::new(
            1,
            1,
            ReverbZoneShape::Sphere {
                center: Vec3::ZERO,
                inner_radius: 2.0,
                outer_radius: 10.0,
            },
            ReverbPresetParams::small_room(),
        ),
        ReverbZone::new(
            2,
            2,
            ReverbZoneShape::Sphere {
                center: Vec3::new(3.0, 0.0, 0.0),
                inner_radius: 1.5,
                outer_radius: 8.0,
            },
            ReverbPresetParams::hall(),
        ),
    ];
    let mut scratch = Vec::with_capacity(4);
    let pos = Vec3::new(2.0, 0.0, 0.0);
    assert_eq!(
        evaluate_reverb_zones(zones.iter(), pos, ReverbPresetParams::dry()),
        evaluate_reverb_zones_with_scratch(
            zones.iter(),
            pos,
            ReverbPresetParams::dry(),
            &mut scratch
        )
    );
}
