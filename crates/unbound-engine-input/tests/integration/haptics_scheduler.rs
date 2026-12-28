use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    ActionMap, AdsrEnvelope, DeviceAssignment, DisconnectPolicy, GamepadBackend, GamepadId,
    HapticChannel, HapticDisconnectPolicy, HapticEventId, HapticEventRequest, HapticMixMode,
    HapticSchedulerConfig, HapticSchedulerEvent, HapticWaveform, HapticWaveformScheduler,
    HotplugReassignPolicy, InputContextStack, JoinOnPressPolicy, KeyframeWaveform,
    NullGamepadBackend, PlayerInputRouter, PlayerRouterConfig, PlayerSlot, PriorityDuckingConfig,
    RumbleEnvelope, RumbleMotorLevel, SlotBindingState, SlotHapticLimiter, WaveformKeyframe,
};

fn slot(idx: u8) -> PlayerSlot {
    PlayerSlot::new(idx).unwrap_or_else(|err| panic!("valid player slot {idx}: {err}"))
}

#[test]
fn adsr_and_keyframe_envelopes_evaluate_dual_motors_deterministically() {
    let adsr = AdsrEnvelope::new(4, 2, 3, 0.5, 4);
    assert_eq!(adsr.total_duration_ticks(), 13);

    let wf = HapticWaveform::adsr(1.0, 0.4, adsr);
    // Attack: ticks 0..4 -> 0.25, 0.5, 0.75, 1.0
    assert!((wf.evaluate(0).strong - 0.25).abs() < 1e-6);
    assert!((wf.evaluate(0).weak - 0.10).abs() < 1e-6);
    assert!((wf.evaluate(3).strong - 1.0).abs() < 1e-6);
    assert!((wf.evaluate(3).weak - 0.4).abs() < 1e-6);

    // Decay: ticks 4..6 -> 0.75, 0.50
    assert!((wf.evaluate(4).strong - 0.75).abs() < 1e-6);
    assert!((wf.evaluate(5).strong - 0.50).abs() < 1e-6);

    // Sustain: ticks 6..9 -> 0.50
    assert!((wf.evaluate(6).strong - 0.50).abs() < 1e-6);
    assert!((wf.evaluate(8).strong - 0.50).abs() < 1e-6);

    // Release: ticks 9..13 -> 0.50, 0.375, 0.25, 0.125, then 0.0
    assert!((wf.evaluate(9).strong - 0.50).abs() < 1e-6);
    assert!((wf.evaluate(11).strong - 0.25).abs() < 1e-6);
    assert_eq!(wf.evaluate(13), RumbleMotorLevel::ZERO);

    // Out-of-order keyframes normalize identically to sorted keyframes
    let kf_unsorted = KeyframeWaveform::new(
        vec![
            WaveformKeyframe::new(10, 0.2, 0.8),
            WaveformKeyframe::new(0, 0.0, 0.0),
            WaveformKeyframe::new(4, 1.0, 0.2),
        ],
        12,
    );
    let kf_sorted = KeyframeWaveform::new(
        vec![
            WaveformKeyframe::new(0, 0.0, 0.0),
            WaveformKeyframe::new(4, 1.0, 0.2),
            WaveformKeyframe::new(10, 0.2, 0.8),
        ],
        12,
    );
    assert_eq!(kf_unsorted, kf_sorted);

    // Midpoint between tick 0 (0.0, 0.0) and tick 4 (1.0, 0.2) -> (0.5, 0.1)
    let mid = kf_unsorted.evaluate(2);
    assert!((mid.strong - 0.5).abs() < 1e-6);
    assert!((mid.weak - 0.1).abs() < 1e-6);
    // After final keyframe but before duration -> holds final keyframe
    assert_eq!(kf_unsorted.evaluate(11), RumbleMotorLevel::new(0.2, 0.8));
    // At duration -> zero
    assert_eq!(kf_unsorted.evaluate(12), RumbleMotorLevel::ZERO);
}

#[test]
fn priority_ducking_preemption_slot_limiter_and_global_intensity() {
    let p1 = slot(1);
    let pad1 = GamepadId(10);

    let cfg = HapticSchedulerConfig {
        max_slots: 4,
        max_events_per_slot: 2,
        mix_mode: HapticMixMode::AdditiveClamped,
        ducking: PriorityDuckingConfig::new(true, 160, 20, 0.25),
        disconnect_policy: HapticDisconnectPolicy::SilenceAndCancel,
        hotplug_policy: HotplugReassignPolicy::ReclaimDisconnectedSlot,
    };
    let mut sched = HapticWaveformScheduler::with_config(cfg);
    sched.bind_gamepad(0, p1, pad1);

    // Low priority ambient rumble (0.8 strong, 0.4 weak)
    let low_id = sched.schedule(
        0,
        HapticEventRequest::new(p1, HapticWaveform::constant(0.8, 0.4, 20))
            .with_channel(HapticChannel::Ambient)
            .with_priority(50),
    );
    assert!(low_id.is_some());

    // High priority impact (0.4 strong, 0.6 weak, priority 200 >= 160 threshold -> ducks low by 0.25)
    let high_id = sched.schedule(
        0,
        HapticEventRequest::new(p1, HapticWaveform::constant(0.4, 0.6, 5))
            .with_channel(HapticChannel::Combat)
            .with_priority(200),
    );
    assert!(high_id.is_some());

    // Even lower priority event gets rejected because max_events_per_slot == 2
    let rejected = sched.schedule(
        0,
        HapticEventRequest::new(p1, HapticWaveform::constant(1.0, 1.0, 10)).with_priority(10),
    );
    assert!(rejected.is_none());

    // Expected AdditiveClamped with ducking:
    // strong = 0.4 + 0.8 * 0.25 = 0.6
    // weak   = 0.6 + 0.4 * 0.25 = 0.7
    let levels = sched.step_tick(0);
    let lvl = levels.get(&pad1).copied().unwrap_or_default();
    assert!((lvl.strong - 0.6).abs() < 1e-6);
    assert!((lvl.weak - 0.7).abs() < 1e-6);

    // Apply per-slot limiter (gain 0.8, max_strong 0.4, max_weak 0.5) & global intensity 0.9
    sched.set_slot_limiter(p1, SlotHapticLimiter::new(0.8, 0.4, 0.5));
    sched.set_global_intensity(0.9);
    let levels_limited = sched.step_tick(1);
    let limited = levels_limited.get(&pad1).copied().unwrap_or_default();
    // strong: 0.6 * 0.8 * 0.9 = 0.432 -> clamped to 0.4
    // weak:   0.7 * 0.8 * 0.9 = 0.504 -> clamped to 0.5
    assert!((limited.strong - 0.4).abs() < 1e-6);
    assert!((limited.weak - 0.5).abs() < 1e-6);

    // Preempt low-priority event with urgent system event (priority 250)
    let urgent_id = sched.schedule(
        2,
        HapticEventRequest::new(p1, HapticWaveform::constant(0.9, 0.9, 4))
            .with_channel(HapticChannel::System)
            .with_priority(250),
    );
    assert!(urgent_id.is_some());
    assert_eq!(sched.slot_event_count(p1), 2);
    assert!(sched.events().iter().any(|ev| matches!(
        ev,
        HapticSchedulerEvent::EventPreempted {
            evicted_priority: 50,
            incoming_priority: 250,
            ..
        }
    )));
}

#[test]
fn hotplug_disconnect_silence_reconnect_resume_and_no_residual_rumble() {
    let p1 = slot(1);
    let p2 = slot(2);
    let pad_a = GamepadId(1);
    let pad_b = GamepadId(2);
    let pad_replacement = GamepadId(3);

    let cfg = HapticSchedulerConfig {
        max_slots: 4,
        max_events_per_slot: 8,
        mix_mode: HapticMixMode::Max,
        ducking: PriorityDuckingConfig::default(),
        disconnect_policy: HapticDisconnectPolicy::SilenceAndPause {
            max_pause_ticks: 20,
        },
        hotplug_policy: HotplugReassignPolicy::ReclaimDisconnectedSlot,
    };
    let mut sched = HapticWaveformScheduler::with_config(cfg);
    let mut backend = NullGamepadBackend::new();

    sched.bind_gamepad(0, p1, pad_a);
    sched.bind_gamepad(0, p2, pad_b);

    // Schedule a 10-tick constant rumble on P1 and P2
    let _ = sched.schedule(
        0,
        HapticEventRequest::new(p1, HapticWaveform::constant(0.9, 0.5, 10)),
    );
    let _ = sched.schedule(
        0,
        HapticEventRequest::new(p2, HapticWaveform::constant(0.6, 0.3, 10)),
    );

    let _ = sched.step_tick(0);
    sched.flush_to_backend(&mut backend, 16);
    assert_eq!(backend.active_rumble_count(), 2);
    assert_eq!(sched.gamepad_level(pad_a), RumbleMotorLevel::new(0.9, 0.5));
    assert_eq!(sched.gamepad_level(pad_b), RumbleMotorLevel::new(0.6, 0.3));

    // Tick 3: P1's gamepad disconnects -> must immediately silence pad_a and pause P1's waveform
    assert_eq!(sched.on_gamepad_disconnected(3, pad_a), Some(p1));
    assert_eq!(
        sched.slot_binding(p1),
        Some(SlotBindingState::Disconnected {
            last_gamepad: pad_a,
            disconnected_at_tick: 3,
        })
    );
    let _ = sched.step_tick(3);
    sched.flush_to_backend(&mut backend, 16);
    // pad_a stopped (no residual rumble!), only pad_b active
    assert_eq!(backend.active_rumble_count(), 1);
    assert_eq!(sched.gamepad_level(pad_a), RumbleMotorLevel::ZERO);
    assert_eq!(sched.slot_level(p1), RumbleMotorLevel::ZERO);
    assert_eq!(sched.gamepad_level(pad_b), RumbleMotorLevel::new(0.6, 0.3));

    // Tick 8 (5 ticks paused): replacement gamepad hot-plugs -> reclaims P1 seamlessly!
    assert_eq!(sched.on_gamepad_connected(8, pad_replacement), Some(p1));
    assert_eq!(sched.connected_gamepad_for_slot(p1), Some(pad_replacement));
    let _ = sched.step_tick(8);
    sched.flush_to_backend(&mut backend, 16);
    assert_eq!(backend.active_rumble_count(), 2);
    assert_eq!(
        sched.gamepad_level(pad_replacement),
        RumbleMotorLevel::new(0.9, 0.5)
    );

    // Remaining duration for P1: originally 10 ticks from tick 0, paused 5 ticks (3..8),
    // so active ticks are 0..3 (3 ticks) and 8..15 (7 ticks) -> expires at tick 15.
    let _ = sched.step_tick(14);
    assert_eq!(
        sched.gamepad_level(pad_replacement),
        RumbleMotorLevel::new(0.9, 0.5)
    );
    let _ = sched.step_tick(15);
    sched.flush_to_backend(&mut backend, 16);
    assert_eq!(sched.gamepad_level(pad_replacement), RumbleMotorLevel::ZERO);
    assert_eq!(backend.active_rumble_count(), 0);
}

#[test]
fn disconnect_cancel_and_migrate_policies_and_router_sync() {
    let p1 = slot(1);
    let p2 = slot(2);
    let pad1 = GamepadId(100);
    let pad2 = GamepadId(200);

    // 1. SilenceAndMigrate policy
    let migrate_cfg = HapticSchedulerConfig {
        disconnect_policy: HapticDisconnectPolicy::SilenceAndMigrate { fallback_slot: p2 },
        ..HapticSchedulerConfig::default()
    };
    let mut sched = HapticWaveformScheduler::with_config(migrate_cfg);
    sched.bind_gamepad(0, p1, pad1);
    sched.bind_gamepad(0, p2, pad2);
    let _ = sched.schedule(
        0,
        HapticEventRequest::new(p1, HapticWaveform::constant(0.75, 0.25, 10)),
    );
    let _ = sched.step_tick(0);
    assert_eq!(sched.gamepad_level(pad1), RumbleMotorLevel::new(0.75, 0.25));
    assert_eq!(sched.gamepad_level(pad2), RumbleMotorLevel::ZERO);

    // Disconnect pad1 -> migrates active event to p2 (pad2)
    let _ = sched.on_gamepad_disconnected(2, pad1);
    let _ = sched.step_tick(2);
    assert_eq!(sched.gamepad_level(pad1), RumbleMotorLevel::ZERO);
    assert_eq!(sched.gamepad_level(pad2), RumbleMotorLevel::new(0.75, 0.25));

    // 2. Sync directly from PlayerInputRouter
    let router_cfg =
        PlayerRouterConfig::new(4, JoinOnPressPolicy::Disabled, DisconnectPolicy::RetainSlot)
            .unwrap_or_else(|err| panic!("valid router config: {err}"));
    let mut router = PlayerInputRouter::new(router_cfg, ActionMap::new(), InputContextStack::new());
    let _ = router.assign_slot(p1, DeviceAssignment::Gamepad(GamepadId(7)));
    let _ = router.assign_slot(p2, DeviceAssignment::Gamepad(GamepadId(8)));

    let mut synced = HapticWaveformScheduler::new();
    synced.sync_from_router(0, &router);
    assert_eq!(synced.connected_gamepad_for_slot(p1), Some(GamepadId(7)));
    assert_eq!(synced.connected_gamepad_for_slot(p2), Some(GamepadId(8)));

    let _ = synced.schedule(
        0,
        HapticEventRequest::new(p1, HapticWaveform::constant(0.5, 0.5, 20)),
    );
    let _ = synced.step_tick(0);
    assert_eq!(
        synced.gamepad_level(GamepadId(7)),
        RumbleMotorLevel::new(0.5, 0.5)
    );

    // Simulate router disconnect on GamepadId(7) and sync
    router.push_raw(unbound_engine_input::RawInputEvent::GamepadDisconnected { id: GamepadId(7) });
    let _ = router.step_fixed_tick(5, true);
    synced.sync_from_router(5, &router);
    let _ = synced.step_tick(5);
    assert_eq!(synced.gamepad_level(GamepadId(7)), RumbleMotorLevel::ZERO);
}

#[test]
fn dual_run_and_out_of_order_registration_are_bit_exact() {
    let p1 = slot(1);
    let p2 = slot(2);
    let pad1 = GamepadId(1);
    let pad2 = GamepadId(2);

    let make_requests = || {
        vec![
            HapticEventRequest::new(
                p1,
                HapticWaveform::adsr(0.9, 0.3, AdsrEnvelope::new(3, 2, 4, 0.6, 3)),
            )
            .with_channel(HapticChannel::Combat)
            .with_priority(180),
            HapticEventRequest::new(
                p1,
                HapticWaveform::keyframes(
                    vec![
                        WaveformKeyframe::new(0, 0.2, 0.4),
                        WaveformKeyframe::new(5, 0.7, 0.9),
                        WaveformKeyframe::new(10, 0.1, 0.2),
                    ],
                    12,
                ),
            )
            .with_channel(HapticChannel::Movement)
            .with_priority(100),
            HapticEventRequest::new(p1, HapticWaveform::pulse(0.6, 0.5, 2, 2, 12))
                .with_channel(HapticChannel::Ambient)
                .with_priority(60),
            HapticEventRequest::new(
                p2,
                HapticWaveform::legacy(0.8, 0.4, 10, RumbleEnvelope::EaseOutQuad),
            )
            .with_channel(HapticChannel::System)
            .with_priority(220),
        ]
    };

    let cfg = HapticSchedulerConfig {
        max_slots: 4,
        max_events_per_slot: 2, // Also exercises preemption order-independence!
        mix_mode: HapticMixMode::AdditiveClamped,
        ..HapticSchedulerConfig::default()
    };

    let run_scenario =
        |reverse_order: bool| -> (Vec<[u8; 32]>, Vec<(RumbleMotorLevel, RumbleMotorLevel)>) {
            let mut sched = HapticWaveformScheduler::with_config(cfg);
            if reverse_order {
                sched.set_slot_limiter(p2, SlotHapticLimiter::new(0.75, 0.9, 0.8));
                sched.set_slot_limiter(p1, SlotHapticLimiter::new(0.9, 0.85, 0.95));
                sched.bind_gamepad(0, p2, pad2);
                sched.bind_gamepad(0, p1, pad1);
            } else {
                sched.set_slot_limiter(p1, SlotHapticLimiter::new(0.9, 0.85, 0.95));
                sched.set_slot_limiter(p2, SlotHapticLimiter::new(0.75, 0.9, 0.8));
                sched.bind_gamepad(0, p1, pad1);
                sched.bind_gamepad(0, p2, pad2);
            }

            let mut reqs = make_requests();
            if reverse_order {
                reqs.reverse();
            }
            let _ = sched.schedule_batch(0, reqs);

            let mut hashes = Vec::new();
            let mut outputs = Vec::new();
            for tick in 0..16 {
                let _ = sched.step_tick(tick);
                hashes.push(sched.state_hash());
                outputs.push((sched.gamepad_level(pad1), sched.gamepad_level(pad2)));
            }
            (hashes, outputs)
        };

    let (hashes_a, out_a) = run_scenario(false);
    let (hashes_b, out_b) = run_scenario(false);
    let (hashes_rev, out_rev) = run_scenario(true);

    // Dual run bit-exact
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(out_a, out_b);

    // Out-of-order registration bit-exact
    assert_eq!(hashes_a, hashes_rev);
    assert_eq!(out_a.len(), out_rev.len());
    for (a, r) in out_a.iter().zip(out_rev.iter()) {
        assert!(a.0.bit_eq(r.0));
        assert!(a.1.bit_eq(r.1));
    }
}

#[test]
fn nan_inf_and_out_of_bounds_parameters_never_panic() {
    let p1 = slot(1);
    let pad1 = GamepadId(42);

    let cfg = HapticSchedulerConfig {
        max_slots: 0,           // OOB low -> clamped to MIN_PLAYER_SLOTS
        max_events_per_slot: 0, // OOB -> clamped to 1
        mix_mode: HapticMixMode::AdditiveClamped,
        ducking: PriorityDuckingConfig::new(true, 100, 0, f32::NAN),
        disconnect_policy: HapticDisconnectPolicy::SilenceAndPause {
            max_pause_ticks: u32::MAX,
        },
        hotplug_policy: HotplugReassignPolicy::ReclaimOrLowestFreeSlot,
    };
    let mut sched = HapticWaveformScheduler::with_config(cfg);
    sched.bind_gamepad(0, p1, pad1);
    sched.set_global_intensity(f32::NAN);
    assert_eq!(sched.global_intensity(), 0.0);
    sched.set_global_intensity(f32::INFINITY);
    assert_eq!(sched.global_intensity(), 0.0);
    sched.set_global_intensity(-5.0);
    assert_eq!(sched.global_intensity(), 0.0);
    sched.set_global_intensity(99.0);
    assert_eq!(sched.global_intensity(), 1.0);

    sched.set_slot_limiter(p1, SlotHapticLimiter::new(f32::NEG_INFINITY, f32::NAN, 5.0));
    let lim = sched.slot_limiter(p1);
    assert_eq!(lim.gain, 0.0);
    assert_eq!(lim.max_strong, 0.0);
    assert_eq!(lim.max_weak, 1.0);
    sched.clear_slot_limiter(p1);

    // NaN / Inf waveforms never panic and produce finite outputs
    let nan_adsr = HapticWaveform::adsr(
        f32::NAN,
        f32::INFINITY,
        AdsrEnvelope::new(u32::MAX, u32::MAX, u32::MAX, f32::NAN, u32::MAX),
    );
    assert_eq!(nan_adsr.evaluate(0), RumbleMotorLevel::ZERO);
    assert_eq!(nan_adsr.evaluate(u32::MAX), RumbleMotorLevel::ZERO);
    assert!(
        sched
            .schedule(0, HapticEventRequest::new(p1, nan_adsr))
            .is_none()
    );

    let oob_kf = HapticWaveform::keyframes(
        vec![
            WaveformKeyframe::new(0, f32::NAN, -10.0),
            WaveformKeyframe::new(u32::MAX, 50.0, f32::INFINITY),
        ],
        u32::MAX,
    );
    let _ = sched.schedule(u64::MAX - 2, HapticEventRequest::new(p1, oob_kf));
    let _ = sched.step_tick(u64::MAX);
    let lvl = sched.gamepad_level(pad1);
    assert!(lvl.strong.is_finite() && lvl.weak.is_finite());
    assert!((0.0..=1.0).contains(&lvl.strong));
    assert!((0.0..=1.0).contains(&lvl.weak));
}

#[test]
fn pie_participant_zero_leak_normal_and_panic_rollback() {
    let p1 = slot(1);
    let p2 = slot(2);
    let pad1 = GamepadId(1);
    let pad2 = GamepadId(2);

    let mut sched = HapticWaveformScheduler::new();
    assert_eq!(sched.participant_name(), "haptics_scheduler");
    sched.bind_gamepad(0, p1, pad1);
    sched.set_slot_limiter(p1, SlotHapticLimiter::new(0.8, 0.9, 0.9));
    let pre_pie_hash = sched.state_hash();

    let mutate_in_pie = |s: &mut HapticWaveformScheduler| {
        s.bind_gamepad(1, p2, pad2);
        s.set_global_intensity(0.5);
        s.set_slot_limiter(p2, SlotHapticLimiter::muted());
        let _ = s.schedule(
            1,
            HapticEventRequest::new(p1, HapticWaveform::constant(1.0, 0.8, 30))
                .with_explicit_id(HapticEventId(777)),
        );
        let _ = s.step_tick(2);
        let _ = s.on_gamepad_disconnected(3, pad1);
    };

    // Normal PIE lifecycle
    {
        let participant: &mut dyn PieParticipant = &mut sched;
        participant.capture_pie_snapshot();
    }
    mutate_in_pie(&mut sched);
    assert_ne!(sched.state_hash(), pre_pie_hash);
    assert!(sched.active_event_count() > 0);

    {
        let participant: &mut dyn PieParticipant = &mut sched;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }
    assert_eq!(sched.active_event_count(), 0);
    assert_eq!(sched.connected_gamepad_for_slot(p1), Some(pad1));
    assert_eq!(sched.connected_gamepad_for_slot(p2), None);
    assert_eq!(sched.global_intensity(), 1.0);
    assert_eq!(sched.state_hash(), pre_pie_hash);

    // Panic rollback PIE lifecycle
    sched.capture_pie_snapshot();
    let res = catch_unwind(AssertUnwindSafe(|| {
        mutate_in_pie(&mut sched);
        panic!("simulated PIE panic during haptic playback");
    }));
    assert!(res.is_err());

    sched.reset_pie_state();
    sched.restore_pie_snapshot();
    assert_eq!(sched.active_event_count(), 0);
    assert_eq!(sched.state_hash(), pre_pie_hash);
}
