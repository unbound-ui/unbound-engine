use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    INPUT_TRIGGER_DEADZONE_HYSTERESIS_GATE_HASH_DOMAIN, InputTriggerDeadzoneHysteresisGate,
    TRIGGER_GATE_BPS_SCALE, TriggerGateChannelId, TriggerGateConfig, TriggerGateError,
    TriggerGateEventKind, TriggerPullStage,
};

#[test]
fn integration_two_stage_deadzone_hysteresis_full_lifecycle_and_direct_jumps() {
    let cfg = TriggerGateConfig::new(1_000, 9_000, 3_000, 2_000, 8_000, 7_000, 1);
    let left_trigger = TriggerGateChannelId::new(1);
    let right_trigger = TriggerGateChannelId::new(2);

    let mut gate = InputTriggerDeadzoneHysteresisGate::with_default_config(cfg)
        .unwrap_or_else(|err| panic!("gate init failed: {err}"));
    assert_eq!(gate.register_channel(left_trigger), Ok(()));
    assert_eq!(gate.register_channel(right_trigger), Ok(()));

    // Inside inner deadzone -> normalized 0, stays Released.
    let u1 = gate
        .update_channel(left_trigger, 1, 900)
        .unwrap_or_else(|err| panic!("frame 1 failed: {err}"));
    assert_eq!(u1.stage, TriggerPullStage::Released);
    assert_eq!(u1.normalized_pressure_bps, 0);
    assert!(u1.event.is_none());

    // Enter HalfPull at 3_000 (normalized (3000-1000)/8000 * 10000 = 2500).
    let u2 = gate
        .update_channel(left_trigger, 2, 3_000)
        .unwrap_or_else(|err| panic!("frame 2 failed: {err}"));
    assert_eq!(u2.stage, TriggerPullStage::HalfPull);
    assert!(u2.stage.is_engaged());
    assert!(!u2.stage.is_full_pull());
    assert_eq!(u2.normalized_pressure_bps, 2_500);
    let ev2 = u2
        .event
        .unwrap_or_else(|| panic!("expected HalfPullEntered"));
    assert_eq!(ev2.kind, TriggerGateEventKind::HalfPullEntered);
    assert_eq!(ev2.from_stage, TriggerPullStage::Released);
    assert_eq!(ev2.to_stage, TriggerPullStage::HalfPull);
    assert_eq!(ev2.normalized_pressure_bps, 2_500);

    // Dip to 2_100 (within [half_exit=2000, half_enter=3000)) -> latched in HalfPull.
    let u3 = gate
        .update_channel(left_trigger, 3, 2_100)
        .unwrap_or_else(|err| panic!("frame 3 failed: {err}"));
    assert_eq!(u3.stage, TriggerPullStage::HalfPull);
    assert!(u3.event.is_none());

    // Pull to 9_000 -> FullPull, saturated normalized pressure 10_000.
    let u4 = gate
        .update_channel(left_trigger, 4, 9_000)
        .unwrap_or_else(|err| panic!("frame 4 failed: {err}"));
    assert_eq!(u4.stage, TriggerPullStage::FullPull);
    assert!(u4.stage.is_full_pull());
    assert_eq!(u4.normalized_pressure_bps, TRIGGER_GATE_BPS_SCALE);
    let ev4 = u4
        .event
        .unwrap_or_else(|| panic!("expected FullPullEntered"));
    assert_eq!(ev4.kind, TriggerGateEventKind::FullPullEntered);
    assert_eq!(ev4.from_stage, TriggerPullStage::HalfPull);
    assert_eq!(ev4.to_stage, TriggerPullStage::FullPull);

    // Dip to 7_000 (at full_exit boundary) -> still FullPull.
    let u5 = gate
        .update_channel(left_trigger, 5, 7_000)
        .unwrap_or_else(|err| panic!("frame 5 failed: {err}"));
    assert_eq!(u5.stage, TriggerPullStage::FullPull);
    assert!(u5.event.is_none());

    // Drop to 6_999 -> exits FullPull to HalfPull.
    let u6 = gate
        .update_channel(left_trigger, 6, 6_999)
        .unwrap_or_else(|err| panic!("frame 6 failed: {err}"));
    assert_eq!(u6.stage, TriggerPullStage::HalfPull);
    let ev6 = u6
        .event
        .unwrap_or_else(|| panic!("expected FullPullExitedToHalf"));
    assert_eq!(ev6.kind, TriggerGateEventKind::FullPullExitedToHalf);
    assert_eq!(ev6.from_stage, TriggerPullStage::FullPull);
    assert_eq!(ev6.to_stage, TriggerPullStage::HalfPull);

    // Drop to 1_999 -> releases from HalfPull to Released.
    let u7 = gate
        .update_channel(left_trigger, 7, 1_999)
        .unwrap_or_else(|err| panic!("frame 7 failed: {err}"));
    assert_eq!(u7.stage, TriggerPullStage::Released);
    let ev7 = u7
        .event
        .unwrap_or_else(|| panic!("expected HalfPullReleased"));
    assert_eq!(ev7.kind, TriggerGateEventKind::HalfPullReleased);

    // Right trigger: fast slam directly from Released -> FullPull -> Released.
    let r1 = gate
        .update_channel(right_trigger, 8, 9_500)
        .unwrap_or_else(|err| panic!("right slam failed: {err}"));
    assert_eq!(r1.stage, TriggerPullStage::FullPull);
    assert_eq!(r1.normalized_pressure_bps, TRIGGER_GATE_BPS_SCALE);
    assert_eq!(
        r1.event.map(|e| (e.from_stage, e.to_stage, e.kind)),
        Some((
            TriggerPullStage::Released,
            TriggerPullStage::FullPull,
            TriggerGateEventKind::FullPullEntered,
        ))
    );

    let r2 = gate
        .update_channel(right_trigger, 9, 0)
        .unwrap_or_else(|err| panic!("right release failed: {err}"));
    assert_eq!(r2.stage, TriggerPullStage::Released);
    assert_eq!(r2.normalized_pressure_bps, 0);
    assert_eq!(
        r2.event.map(|e| (e.from_stage, e.to_stage, e.kind)),
        Some((
            TriggerPullStage::FullPull,
            TriggerPullStage::Released,
            TriggerGateEventKind::FullPullReleased,
        ))
    );

    assert_eq!(gate.total_events_emitted(), 6);
}

#[test]
fn integration_stable_frame_debounce_and_candidate_switching() {
    let cfg = TriggerGateConfig::new(500, 9_500, 3_000, 2_200, 8_000, 7_000, 3);
    let ch = TriggerGateChannelId::new(7);
    let mut gate = InputTriggerDeadzoneHysteresisGate::with_default_config(cfg)
        .unwrap_or_else(|err| panic!("init failed: {err}"));
    assert_eq!(gate.register_channel(ch), Ok(()));

    // 2 frames at HalfPull candidate, then jump to FullPull candidate -> resets counter to 1.
    assert!(
        gate.update_channel(ch, 10, 4_000)
            .unwrap_or_else(|err| panic!("{err}"))
            .event
            .is_none()
    );
    assert!(
        gate.update_channel(ch, 11, 4_200)
            .unwrap_or_else(|err| panic!("{err}"))
            .event
            .is_none()
    );
    let st11 = gate
        .channel_state(ch)
        .unwrap_or_else(|| panic!("missing channel state"));
    assert_eq!(st11.pending_stage, Some(TriggerPullStage::HalfPull));
    assert_eq!(st11.pending_stable_frames, 2);

    // Frame 12 jumps to FullPull -> pending switches to FullPull with count 1.
    assert!(
        gate.update_channel(ch, 12, 8_500)
            .unwrap_or_else(|err| panic!("{err}"))
            .event
            .is_none()
    );
    let st12 = gate
        .channel_state(ch)
        .unwrap_or_else(|| panic!("missing channel state"));
    assert_eq!(st12.stage, TriggerPullStage::Released);
    assert_eq!(st12.pending_stage, Some(TriggerPullStage::FullPull));
    assert_eq!(st12.pending_stable_frames, 1);

    // Frames 13 & 14 hold FullPull -> commits FullPull on frame 14.
    assert!(
        gate.update_channel(ch, 13, 8_600)
            .unwrap_or_else(|err| panic!("{err}"))
            .event
            .is_none()
    );
    let u14 = gate
        .update_channel(ch, 14, 8_700)
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(u14.stage, TriggerPullStage::FullPull);
    assert_eq!(
        u14.event.map(|e| e.kind),
        Some(TriggerGateEventKind::FullPullEntered)
    );

    // Updating channel config mid-debounce clears pending candidate deterministically.
    assert!(
        gate.update_channel(ch, 15, 1_000)
            .unwrap_or_else(|err| panic!("{err}"))
            .event
            .is_none()
    );
    assert_eq!(
        gate.channel_state(ch).and_then(|s| s.pending_stage),
        Some(TriggerPullStage::Released)
    );
    let relaxed = TriggerGateConfig::new(500, 9_500, 3_000, 2_200, 8_000, 7_000, 2);
    assert_eq!(gate.set_channel_config(ch, relaxed), Ok(()));
    assert_eq!(gate.channel_state(ch).and_then(|s| s.pending_stage), None);
    assert_eq!(
        gate.channel_state(ch).map(|s| s.pending_stable_frames),
        Some(0)
    );
}

#[test]
fn integration_dual_run_determinism_batch_order_independence_and_error_atomicity() {
    assert_eq!(
        INPUT_TRIGGER_DEADZONE_HYSTERESIS_GATE_HASH_DOMAIN,
        "unbound.input.input_trigger_deadzone_hysteresis_gate.v1"
    );

    let ch1 = TriggerGateChannelId::new(101);
    let ch2 = TriggerGateChannelId::new(202);
    let ch3 = TriggerGateChannelId::new(303);

    let cfg1 = TriggerGateConfig::new(500, 9_500, 3_000, 2_200, 8_000, 7_000, 2);
    let cfg2 = TriggerGateConfig::new(800, 9_200, 2_800, 2_000, 7_500, 6_500, 1);
    let cfg3 = TriggerGateConfig::new(200, 10_000, 4_000, 3_000, 8_500, 7_500, 3);

    let mut run_a = InputTriggerDeadzoneHysteresisGate::new();
    assert_eq!(run_a.register_channel_with_config(ch1, cfg1), Ok(()));
    assert_eq!(run_a.register_channel_with_config(ch2, cfg2), Ok(()));
    assert_eq!(run_a.register_channel_with_config(ch3, cfg3), Ok(()));

    let mut run_b = InputTriggerDeadzoneHysteresisGate::new();
    assert_eq!(run_b.register_channel_with_config(ch3, cfg3), Ok(()));
    assert_eq!(run_b.register_channel_with_config(ch1, cfg1), Ok(()));
    assert_eq!(run_b.register_channel_with_config(ch2, cfg2), Ok(()));

    assert_eq!(run_a.state_digest(), run_b.state_digest());
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    type FrameBatchPair<'a> = (
        u64,
        &'a [(TriggerGateChannelId, u16)],
        &'a [(TriggerGateChannelId, u16)],
    );
    let frames: &[FrameBatchPair<'_>] = &[
        (
            1,
            &[(ch1, 3_500), (ch2, 3_000), (ch3, 4_500)],
            &[(ch3, 4_500), (ch1, 3_500), (ch2, 3_000)],
        ),
        (
            2,
            &[(ch1, 3_600), (ch2, 8_000), (ch3, 4_600)],
            &[(ch2, 8_000), (ch3, 4_600), (ch1, 3_600)],
        ),
        (
            3,
            &[(ch1, 8_500), (ch2, 6_400), (ch3, 4_700)],
            &[(ch3, 4_700), (ch2, 6_400), (ch1, 8_500)],
        ),
        (
            4,
            &[(ch1, 8_600), (ch2, 1_500), (ch3, 9_000)],
            &[(ch2, 1_500), (ch1, 8_600), (ch3, 9_000)],
        ),
    ];

    for &(frame, ordered, scrambled) in frames {
        let out_a = run_a
            .update_batch(frame, ordered)
            .unwrap_or_else(|err| panic!("run_a frame {frame} failed: {err}"));
        let out_b = run_b
            .update_batch(frame, scrambled)
            .unwrap_or_else(|err| panic!("run_b frame {frame} failed: {err}"));
        assert_eq!(out_a, out_b);
        assert_eq!(run_a.state_digest(), run_b.state_digest());
    }

    // Error paths must be atomic and preserve state_digest().
    let frozen_digest = run_a.state_digest();
    assert_eq!(
        run_a.update_channel(ch1, 3, 5_000),
        Err(TriggerGateError::NonMonotonicFrame {
            current_frame: 4,
            provided_frame: 3,
        })
    );
    assert_eq!(
        run_a.update_channel(ch1, 5, 10_001),
        Err(TriggerGateError::PressureOutOfRange {
            channel: ch1,
            pressure_bps: 10_001,
        })
    );
    assert_eq!(
        run_a.update_batch(5, &[(ch1, 5_000), (ch1, 6_000)]),
        Err(TriggerGateError::DuplicateChannelInBatch(ch1))
    );
    assert_eq!(
        run_a.update_batch(5, &[(ch1, 5_000), (TriggerGateChannelId::new(999), 1_000)]),
        Err(TriggerGateError::ChannelNotFound(
            TriggerGateChannelId::new(999)
        ))
    );
    assert_eq!(run_a.state_digest(), frozen_digest);
}

#[test]
fn integration_pie_snapshot_zero_leak_normal_and_panic_rollback() {
    let base_ch = TriggerGateChannelId::new(1);
    let transient_ch = TriggerGateChannelId::new(2);
    let mut gate = InputTriggerDeadzoneHysteresisGate::new();
    assert_eq!(gate.register_channel(base_ch), Ok(()));
    assert_eq!(
        gate.participant_name(),
        "input_trigger_deadzone_hysteresis_gate"
    );

    let pre_enter_hash = gate.state_hash();
    let mutate_during_pie = |g: &mut InputTriggerDeadzoneHysteresisGate| {
        let _ = g.register_channel(transient_ch);
        let _ = g.update_batch(1, &[(base_ch, 4_000), (transient_ch, 9_000)]);
        let _ = g.update_batch(2, &[(base_ch, 4_200), (transient_ch, 9_200)]);
        let _ = g.update_batch(3, &[(base_ch, 8_800), (transient_ch, 9_500)]);
        let _ = g.update_batch(4, &[(base_ch, 8_900), (transient_ch, 0)]);
    };

    // Normal PIE enter -> mutate -> reset + restore lifecycle.
    {
        let participant: &mut dyn PieParticipant = &mut gate;
        participant.capture_pie_snapshot();
    }
    mutate_during_pie(&mut gate);
    assert_ne!(gate.state_hash(), pre_enter_hash);
    assert_eq!(gate.channel_count(), 2);
    assert!(gate.total_events_emitted() > 0);

    {
        let participant: &mut dyn PieParticipant = &mut gate;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }
    assert_eq!(gate.state_hash(), pre_enter_hash);
    assert_eq!(gate.channel_count(), 1);
    assert!(gate.channel_state(transient_ch).is_none());
    assert_eq!(gate.total_events_emitted(), 0);
    assert_eq!(gate.last_frame(), None);

    // Panic rollback path during PIE.
    gate.capture_pie_snapshot();
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        mutate_during_pie(&mut gate);
        panic!("simulated gameplay panic inside PIE trigger gate");
    }));
    assert!(panic_res.is_err());

    <InputTriggerDeadzoneHysteresisGate as PieParticipant>::reset_pie_state(&mut gate);
    gate.restore_pie_snapshot();
    assert_eq!(gate.state_hash(), pre_enter_hash);
    assert_eq!(gate.channel_count(), 1);
    assert!(gate.channel_state(transient_ch).is_none());
    assert_eq!(gate.total_events_emitted(), 0);
    assert_eq!(gate.last_frame(), None);
}
