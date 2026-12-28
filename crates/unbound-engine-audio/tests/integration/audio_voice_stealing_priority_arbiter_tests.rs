use unbound_engine_audio::{
    AUDIO_VOICE_STEALING_PRIORITY_ARBITER_HASH_DOMAIN, AudioVoiceStealingPriorityArbiter,
    VOICE_STEAL_FADE_GAIN_BPS_SCALE, VoiceStealArbiterConfig, VoiceStealArbiterError,
    VoiceStealCueId, VoiceStealDecision, VoiceStealId, VoiceStealRejectReason, VoiceStealRequest,
};
use unbound_engine_core::PieParticipant;

#[test]
fn audio_voice_stealing_priority_arbiter_scoring_eviction_and_tie_breakers() {
    let config = VoiceStealArbiterConfig {
        max_physical_voices: 3,
        priority_weight: 1_000,
        distance_penalty_per_meter: 100,
        max_distance_penalty: 10_000,
        max_audible_distance_mm: 50_000,
        age_penalty_per_tick: 50,
        max_age_penalty_ticks: 100,
        fade_out_grace_ticks: 5,
        max_fading_voices: 4,
        allow_equal_score_steal: false,
        event_log_capacity: 16,
    };
    let mut arbiter = AudioVoiceStealingPriorityArbiter::new(config).expect("valid config");

    // Tick 0: admit voice 1 (prio 4, dist 2m -> score 3800) and voice 2 (prio 4, dist 5m -> score 3500).
    let d1 = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(101), 4, 2_000, 0));
    let d2 = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(102), 4, 5_000, 0));
    assert!(matches!(
        d1,
        VoiceStealDecision::Admitted {
            voice_id: VoiceStealId(1),
            score: 3_800
        }
    ));
    assert!(matches!(
        d2,
        VoiceStealDecision::Admitted {
            voice_id: VoiceStealId(2),
            score: 3_500
        }
    ));

    // Advance 4 ticks -> voice 1 & 2 lose 200 score from age (3600 and 3300).
    for _ in 0..4 {
        let _ = arbiter.step_tick();
    }
    assert_eq!(arbiter.score_active_voice(VoiceStealId(1)), Some(3_600));
    assert_eq!(arbiter.score_active_voice(VoiceStealId(2)), Some(3_300));

    // Tick 4: admit voice 3 with identical live score to voice 2 (prio 4, dist 7m -> 3300),
    // but newer (started_tick=4 vs 0).
    let d3 = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(103), 4, 7_000, 0));
    assert!(matches!(
        d3,
        VoiceStealDecision::Admitted {
            voice_id: VoiceStealId(3),
            score: 3_300
        }
    ));

    // Incoming voice 4 (prio 5, dist 1m -> 4900) must steal voice 2 because voice 2 and voice 3
    // tie at score 3300, and voice 2 is older (started_tick 0 < 4).
    let d4 = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(104), 5, 1_000, 0));
    match d4 {
        VoiceStealDecision::AdmittedWithSteal {
            voice_id,
            score,
            steal_event,
        } => {
            assert_eq!(voice_id, VoiceStealId(4));
            assert_eq!(score, 4_900);
            assert_eq!(steal_event.seq, 1);
            assert_eq!(steal_event.tick, 4);
            assert_eq!(steal_event.victim_voice_id, VoiceStealId(2));
            assert_eq!(steal_event.victim_score, 3_300);
            assert_eq!(steal_event.victim_fade_ticks, 5);
        }
        other => panic!("expected AdmittedWithSteal, got {other:?}"),
    }

    assert_eq!(arbiter.active_voice_count(), 3);
    assert!(arbiter.active_voice(VoiceStealId(2)).is_none());
    assert!(arbiter.fading_voice(VoiceStealId(2)).is_some());
    assert_eq!(arbiter.steal_events().len(), 1);

    // Move voice 1 farther away dynamically so its score drops below voice 3, then steal it.
    arbiter
        .update_voice_distance(VoiceStealId(1), 25_000)
        .expect("update distance");
    assert_eq!(arbiter.score_active_voice(VoiceStealId(1)), Some(1_300));

    let d5 = arbiter.request_voice(
        VoiceStealRequest::new(VoiceStealCueId(105), 6, 0, 2).with_fade_out_grace_ticks(2),
    );
    assert!(matches!(
        d5,
        VoiceStealDecision::AdmittedWithSteal {
            voice_id: VoiceStealId(5),
            steal_event,
            ..
        } if steal_event.victim_voice_id == VoiceStealId(1)
    ));

    // Step 2 ticks: finite voice 5 (duration 2) expires on tick 6; fading voices ramp down cleanly.
    let s1 = arbiter.step_tick();
    assert_eq!(s1.expired_active_count, 0);
    let s2 = arbiter.step_tick();
    assert_eq!(s2.expired_active_count, 1);
    assert!(arbiter.active_voice(VoiceStealId(5)).is_none());
    assert_eq!(arbiter.stats().expired_voices, 1);

    // Remaining fade ticks for voice 2 & voice 1 should finish after 3 more ticks.
    for _ in 0..3 {
        let _ = arbiter.step_tick();
    }
    assert_eq!(arbiter.fading_voice_count(), 0);
    assert_eq!(arbiter.stats().completed_fades, 2);
}

#[test]
fn audio_voice_stealing_priority_arbiter_protection_fade_cap_and_log_bounds() {
    let config = VoiceStealArbiterConfig {
        max_physical_voices: 2,
        fade_out_grace_ticks: 4,
        max_fading_voices: 2,
        allow_equal_score_steal: true,
        event_log_capacity: 2,
        ..VoiceStealArbiterConfig::default()
    };
    let mut arbiter = AudioVoiceStealingPriorityArbiter::new(config).expect("valid config");

    // Fill 2 slots: voice 1 protected, voice 2 unprotected.
    let _ = arbiter
        .request_voice(VoiceStealRequest::new(VoiceStealCueId(1), 1, 0, 0).with_protected(true));
    let _ = arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(2), 3, 0, 0));

    // Equal-score steal is enabled: incoming prio 3 steals voice 2 (voice 1 is protected).
    for idx in 0..3_u32 {
        let decision =
            arbiter.request_voice(VoiceStealRequest::new(VoiceStealCueId(10 + idx), 3, 0, 0));
        assert!(matches!(
            decision,
            VoiceStealDecision::AdmittedWithSteal { .. }
        ));
    }

    // Protected voice 1 must still be active.
    assert!(arbiter.active_voice(VoiceStealId(1)).is_some());
    // Fading table is capped at 2, so 1 of the 3 stolen voices was truncated.
    assert_eq!(arbiter.fading_voice_count(), 2);
    assert_eq!(arbiter.stats().truncated_fades, 1);
    // Event log capacity is 2, retaining only the latest two steal events (seq 2 and seq 3).
    assert_eq!(arbiter.steal_events().len(), 2);
    assert_eq!(arbiter.steal_events()[0].seq, 2);
    assert_eq!(arbiter.steal_events()[1].seq, 3);

    // Manual stop with fade grace moves active voice into fading table and respects gain bps.
    let faded = arbiter
        .stop_voice(VoiceStealId(1), true)
        .expect("stop active voice 1");
    assert!(faded);
    let fading = arbiter
        .fading_voice(VoiceStealId(1))
        .expect("voice 1 should be fading");
    assert_eq!(fading.stolen_by, None);
    assert_eq!(fading.fade_gain_bps(), VOICE_STEAL_FADE_GAIN_BPS_SCALE);

    // Stopping an unknown voice returns UnknownVoice error.
    assert_eq!(
        arbiter.stop_voice(VoiceStealId(999), false),
        Err(VoiceStealArbiterError::UnknownVoice(VoiceStealId(999)))
    );
}

#[test]
fn audio_voice_stealing_priority_arbiter_determinism_and_pie_rollback() {
    assert_eq!(
        AUDIO_VOICE_STEALING_PRIORITY_ARBITER_HASH_DOMAIN,
        b"unbound.audio.audio_voice_stealing_priority_arbiter.v1"
    );

    let cfg = VoiceStealArbiterConfig {
        max_physical_voices: 4,
        fade_out_grace_ticks: 6,
        max_fading_voices: 4,
        ..VoiceStealArbiterConfig::default()
    };
    let mut a = AudioVoiceStealingPriorityArbiter::new(cfg).expect("valid config a");
    let mut b = AudioVoiceStealingPriorityArbiter::new(cfg).expect("valid config b");

    assert_eq!(
        a.participant_name(),
        "audio_voice_stealing_priority_arbiter"
    );
    assert_eq!(a.state_digest(), b.state_digest());
    assert_eq!(a.state_digest(), PieParticipant::state_hash(&a));

    let workload = [
        VoiceStealRequest::new(VoiceStealCueId(1), 2, 12_000, 20),
        VoiceStealRequest::new(VoiceStealCueId(2), 5, 4_000, 0).with_protected(true),
        VoiceStealRequest::new(VoiceStealCueId(3), 3, 8_000, 15),
        VoiceStealRequest::new(VoiceStealCueId(4), 1, 20_000, 0),
        VoiceStealRequest::new(VoiceStealCueId(5), 6, 1_500, 10),
        VoiceStealRequest::new(VoiceStealCueId(6), 4, 200_000, 5), // culled by distance
    ];

    for (idx, req) in workload.into_iter().enumerate() {
        let da = a.request_voice(req);
        let db = b.request_voice(req);
        assert_eq!(da, db);
        if idx == 5 {
            assert_eq!(
                da,
                VoiceStealDecision::Rejected {
                    reason: VoiceStealRejectReason::CulledByDistance
                }
            );
        }
        let sa = a.step_tick();
        let sb = b.step_tick();
        assert_eq!(sa, sb);
    }

    let baseline_digest = a.state_digest();
    assert_eq!(baseline_digest, b.state_digest());
    assert_eq!(baseline_digest, PieParticipant::state_hash(&a));

    // Capture PIE snapshot, mutate heavily, then restore and assert bit-exact rollback.
    a.capture_pie_snapshot();
    for seq in 0..8_u32 {
        let _ = a.request_voice(VoiceStealRequest::new(
            VoiceStealCueId(50 + seq),
            9,
            500 * seq,
            0,
        ));
        let _ = a.step_tick();
    }
    assert_ne!(a.state_digest(), baseline_digest);

    a.restore_pie_snapshot();
    assert_eq!(a.state_digest(), baseline_digest);
    assert_eq!(a.state_digest(), b.state_digest());
    assert_eq!(a.active_voices(), b.active_voices());
    assert_eq!(a.fading_voices(), b.fading_voices());
    assert_eq!(a.steal_events(), b.steal_events());
    assert_eq!(a.stats(), b.stats());

    // Calling reset_pie_state clears runtime tables while keeping config intact.
    a.reset_pie_state();
    assert_eq!(a.active_voice_count(), 0);
    assert_eq!(a.fading_voice_count(), 0);
    assert!(a.steal_events().is_empty());
    assert_eq!(a.current_tick(), 0);
    assert_eq!(a.config(), cfg);

    // Calling restore_pie_snapshot without a captured snapshot cleanly falls back to reset.
    let _ = a.request_voice(VoiceStealRequest::new(VoiceStealCueId(77), 5, 1_000, 0));
    assert_eq!(a.active_voice_count(), 1);
    a.restore_pie_snapshot();
    assert_eq!(a.active_voice_count(), 0);
}
