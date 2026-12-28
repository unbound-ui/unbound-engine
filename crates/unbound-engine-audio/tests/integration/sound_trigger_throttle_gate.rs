use unbound_engine_audio::{
    SoundThrottleRule, SoundTriggerRequest, SoundTriggerThrottleGate, SuppressReason,
    ThrottleDecision,
};
use unbound_engine_core::PieParticipant;

#[test]
fn cooldown_window_quota_and_spatial_cluster_dedup_work_end_to_end() {
    let mut gate = SoundTriggerThrottleGate::new(
        SoundThrottleRule {
            min_retrigger_ms: 50,
            window_ms: 300,
            max_triggers_in_window: 2,
            cluster_radius_mm: 1_000,
            pitch_jitter_cents: 60,
            gain_jitter_millidb: 120,
            avoid_repeat_bucket: true,
        },
        0xCAFE_BABE_0877,
    );

    let d1 = gate.evaluate(&SoundTriggerRequest {
        sound_id: 10,
        emitter_id: 1,
        position_mm: [0, 0, 0],
        now_ms: 100,
    });
    assert!(matches!(
        d1,
        ThrottleDecision::Allow {
            coalesced_count: 0,
            ..
        }
    ));

    let d2 = gate.evaluate(&SoundTriggerRequest {
        sound_id: 10,
        emitter_id: 2,
        position_mm: [600, 800, 0],
        now_ms: 100,
    });
    assert_eq!(
        d2,
        ThrottleDecision::Suppress(SuppressReason::SpatialClusterMerged)
    );

    let d3 = gate.evaluate(&SoundTriggerRequest {
        sound_id: 10,
        emitter_id: 3,
        position_mm: [5_000, 0, 0],
        now_ms: 120,
    });
    assert_eq!(
        d3,
        ThrottleDecision::Suppress(SuppressReason::CooldownActive)
    );

    let d4 = gate.evaluate(&SoundTriggerRequest {
        sound_id: 10,
        emitter_id: 4,
        position_mm: [5_000, 0, 0],
        now_ms: 150,
    });
    assert!(matches!(
        d4,
        ThrottleDecision::Allow {
            coalesced_count: 1,
            ..
        }
    ));

    let d5 = gate.evaluate(&SoundTriggerRequest {
        sound_id: 10,
        emitter_id: 5,
        position_mm: [12_000, 0, 0],
        now_ms: 210,
    });
    assert_eq!(
        d5,
        ThrottleDecision::Suppress(SuppressReason::WindowQuotaExceeded)
    );

    let d6 = gate.evaluate(&SoundTriggerRequest {
        sound_id: 10,
        emitter_id: 6,
        position_mm: [12_000, 0, 0],
        now_ms: 400,
    });
    assert!(matches!(
        d6,
        ThrottleDecision::Allow {
            coalesced_count: 0,
            ..
        }
    ));

    let stats = gate.stats(10);
    assert_eq!(stats.total_requests, 6);
    assert_eq!(stats.allowed_count, 3);
    assert_eq!(stats.suppressed_spatial_cluster, 1);
    assert_eq!(stats.suppressed_cooldown, 1);
    assert_eq!(stats.suppressed_window_quota, 1);
    assert_eq!(stats.total_coalesced, 1);
    assert_eq!(stats.suppressed_total(), 3);
}

#[test]
fn anti_machine_gun_micro_variation_is_bounded_deterministic_and_avoids_repeat_buckets() {
    let rule = SoundThrottleRule {
        min_retrigger_ms: 0,
        window_ms: 10,
        max_triggers_in_window: 8,
        cluster_radius_mm: 0,
        pitch_jitter_cents: 100,
        gain_jitter_millidb: 200,
        avoid_repeat_bucket: true,
    };

    let mut gate_a = SoundTriggerThrottleGate::new(rule, 0x0087_7001);
    let mut gate_b = SoundTriggerThrottleGate::new(rule, 0x0087_7001);

    let mut prev_pitch = None;
    for step in 0..32_u64 {
        let req = SoundTriggerRequest {
            sound_id: 42,
            emitter_id: step,
            position_mm: [step as i64 * 10_000, 0, 0],
            now_ms: step * 20,
        };
        let dec_a = gate_a.evaluate(&req);
        let dec_b = gate_b.evaluate(&req);
        assert_eq!(dec_a, dec_b);

        match dec_a {
            ThrottleDecision::Allow {
                pitch_offset_cents,
                gain_offset_millidb,
                coalesced_count,
            } => {
                assert!((-100..=100).contains(&pitch_offset_cents));
                assert!((-200..=200).contains(&gain_offset_millidb));
                assert_eq!(coalesced_count, 0);
                if let Some(prev) = prev_pitch {
                    assert_ne!(pitch_offset_cents, prev);
                }
                prev_pitch = Some(pitch_offset_cents);
            }
            ThrottleDecision::Suppress(reason) => {
                panic!("unexpected suppression at step {step}: {reason:?}");
            }
        }
    }

    assert_eq!(gate_a.state_hash(), gate_b.state_hash());
}

#[test]
fn monotonic_timestamp_backwards_and_prune_expired_are_safe() {
    let mut gate = SoundTriggerThrottleGate::new(
        SoundThrottleRule {
            min_retrigger_ms: 50,
            window_ms: 200,
            max_triggers_in_window: 3,
            cluster_radius_mm: 0,
            pitch_jitter_cents: 0,
            gain_jitter_millidb: 0,
            avoid_repeat_bucket: false,
        },
        99,
    );

    let first = gate.evaluate(&SoundTriggerRequest {
        sound_id: 5,
        emitter_id: 1,
        position_mm: [0, 0, 0],
        now_ms: 1_000,
    });
    assert!(first.is_allowed());

    let backwards = gate.evaluate(&SoundTriggerRequest {
        sound_id: 5,
        emitter_id: 2,
        position_mm: [10_000, 0, 0],
        now_ms: 500,
    });
    assert_eq!(
        backwards,
        ThrottleDecision::Suppress(SuppressReason::CooldownActive)
    );

    let equal_ts = gate.evaluate(&SoundTriggerRequest {
        sound_id: 5,
        emitter_id: 3,
        position_mm: [20_000, 0, 0],
        now_ms: 1_000,
    });
    assert_eq!(
        equal_ts,
        ThrottleDecision::Suppress(SuppressReason::CooldownActive)
    );

    assert_eq!(gate.prune_expired(900), 0);
    assert_eq!(gate.active_window_count(5), 1);

    assert_eq!(gate.prune_expired(1_200), 1);
    assert_eq!(gate.active_window_count(5), 0);
}

#[test]
fn extreme_i64_coordinates_and_zero_quota_rules_never_panic() {
    let mut gate = SoundTriggerThrottleGate::new(SoundThrottleRule::default(), 7);
    gate.set_rule(
        1,
        SoundThrottleRule {
            min_retrigger_ms: 0,
            window_ms: 1_000,
            max_triggers_in_window: 0,
            cluster_radius_mm: u64::MAX,
            pitch_jitter_cents: 0,
            gain_jitter_millidb: 0,
            avoid_repeat_bucket: true,
        },
    );
    gate.set_rule(
        2,
        SoundThrottleRule {
            min_retrigger_ms: 0,
            window_ms: 1_000,
            max_triggers_in_window: 4,
            cluster_radius_mm: u64::MAX,
            pitch_jitter_cents: u16::MAX,
            gain_jitter_millidb: u16::MAX,
            avoid_repeat_bucket: true,
        },
    );

    assert_eq!(
        gate.evaluate(&SoundTriggerRequest {
            sound_id: 1,
            emitter_id: 1,
            position_mm: [i64::MIN, i64::MAX, 0],
            now_ms: 10,
        }),
        ThrottleDecision::Suppress(SuppressReason::WindowQuotaExceeded)
    );

    let first_extreme = gate.evaluate(&SoundTriggerRequest {
        sound_id: 2,
        emitter_id: 1,
        position_mm: [i64::MIN, i64::MIN, i64::MIN],
        now_ms: 10,
    });
    assert!(first_extreme.is_allowed());

    let second_extreme = gate.evaluate(&SoundTriggerRequest {
        sound_id: 2,
        emitter_id: 2,
        position_mm: [i64::MAX, i64::MAX, i64::MAX],
        now_ms: 10,
    });
    assert!(second_extreme.is_allowed());
}

#[test]
fn pie_reset_and_snapshot_restore_leave_zero_residue() {
    let mut gate = SoundTriggerThrottleGate::new(SoundThrottleRule::default(), 0x8770_CAFE);
    gate.set_rule(
        33,
        SoundThrottleRule {
            min_retrigger_ms: 25,
            window_ms: 250,
            max_triggers_in_window: 2,
            cluster_radius_mm: 500,
            pitch_jitter_cents: 45,
            gain_jitter_millidb: 90,
            avoid_repeat_bucket: true,
        },
    );

    let initial_hash = gate.state_hash();
    gate.capture_pie_snapshot();

    let first_run = gate.evaluate(&SoundTriggerRequest {
        sound_id: 33,
        emitter_id: 1,
        position_mm: [100, 200, 300],
        now_ms: 100,
    });
    assert!(first_run.is_allowed());
    let merged = gate.evaluate(&SoundTriggerRequest {
        sound_id: 33,
        emitter_id: 2,
        position_mm: [200, 200, 300],
        now_ms: 100,
    });
    assert_eq!(
        merged,
        ThrottleDecision::Suppress(SuppressReason::SpatialClusterMerged)
    );
    assert_ne!(gate.state_hash(), initial_hash);

    gate.reset_for_pie();
    assert_eq!(gate.state_hash(), initial_hash);
    assert_eq!(gate.stats(33).total_requests, 0);
    assert_eq!(gate.active_window_count(33), 0);

    let replay_after_reset = gate.evaluate(&SoundTriggerRequest {
        sound_id: 33,
        emitter_id: 1,
        position_mm: [100, 200, 300],
        now_ms: 100,
    });
    assert_eq!(replay_after_reset, first_run);

    gate.restore_pie_snapshot();
    assert_eq!(gate.state_hash(), initial_hash);
    assert_eq!(gate.participant_name(), "sound_trigger_throttle_gate");
}
