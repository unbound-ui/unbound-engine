use unbound_engine_audio::{
    DEFAULT_SPEED_OF_SOUND_MM_S, DelayedSoundSeq, MAX_GAIN_PERMILLE, MAX_LOWPASS_CUTOFF_HZ,
    MIN_LOWPASS_CUTOFF_HZ, Pos3Mm, PropagationConfig, PropagationError, SoundCueId,
    SoundPropagationDelayQueue,
};
use unbound_engine_core::PieParticipant;

#[test]
fn distant_thunder_and_explosions_arrive_in_exact_deterministic_order() {
    let config = PropagationConfig {
        speed_of_sound_mm_s: DEFAULT_SPEED_OF_SOUND_MM_S,
        max_delay_ms: 10_000,
        max_pending_events: 16,
        air_absorption_per_100m_permille: 150,
        teleport_flush_distance_mm: 50_000,
    };
    let mut queue = SoundPropagationDelayQueue::new(config).expect("valid config");

    // Emit far wave first (686m -> 2000ms), then near wave (343m -> 1000ms),
    // then another 343m wave with higher seq to verify (arrival_ms ASC, seq ASC).
    let far_seq = queue
        .emit_sound(SoundCueId(100), Pos3Mm::new(686_000, 0, 0), 5)
        .expect("emit far")
        .expect("scheduled far");
    let near_a = queue
        .emit_sound(SoundCueId(101), Pos3Mm::new(0, 343_000, 0), 5)
        .expect("emit near a")
        .expect("scheduled near a");
    let near_b = queue
        .emit_sound(SoundCueId(102), Pos3Mm::new(0, 0, -343_000), 5)
        .expect("emit near b")
        .expect("scheduled near b");

    assert_eq!(queue.pending_count(), 3);
    assert!(queue.advance_ms(999).is_empty());
    assert_eq!(queue.current_time_ms(), 999);

    let batch_1 = queue.advance_ms(1);
    assert_eq!(queue.current_time_ms(), 1_000);
    assert_eq!(batch_1.len(), 2);
    assert_eq!(batch_1[0].seq, near_a);
    assert_eq!(batch_1[0].cue_id, SoundCueId(101));
    assert_eq!(batch_1[0].arrival_ms, 1_000);
    assert_eq!(batch_1[0].travel_dist_mm, 343_000);
    assert_eq!(batch_1[1].seq, near_b);
    assert_eq!(batch_1[1].cue_id, SoundCueId(102));
    assert_eq!(batch_1[1].arrival_ms, 1_000);
    assert_eq!(batch_1[1].travel_dist_mm, 343_000);

    let batch_2 = queue.advance_ms(1_500);
    assert_eq!(batch_2.len(), 1);
    assert_eq!(batch_2[0].seq, far_seq);
    assert_eq!(batch_2[0].cue_id, SoundCueId(100));
    assert_eq!(batch_2[0].arrival_ms, 2_000);
    assert_eq!(batch_2[0].travel_dist_mm, 686_000);
    assert!(batch_2[0].air_gain_permille < batch_1[0].air_gain_permille);
    assert!(batch_2[0].lowpass_cutoff_hz < batch_1[0].lowpass_cutoff_hz);
    assert_eq!(queue.pending_count(), 0);
}

#[test]
fn air_absorption_and_lowpass_cutoff_are_monotonically_non_increasing_with_distance() {
    let config = PropagationConfig {
        speed_of_sound_mm_s: 343_000,
        max_delay_ms: 20_000,
        max_pending_events: 64,
        air_absorption_per_100m_permille: 120,
        teleport_flush_distance_mm: 0,
    };
    let mut queue = SoundPropagationDelayQueue::new(config).expect("valid config");

    for step in 0_i64..=10 {
        let dist_mm = step * 100_000;
        let _ = queue
            .emit_sound(SoundCueId(step as u64), Pos3Mm::new(dist_mm, 0, 0), 1)
            .expect("emit ok")
            .expect("scheduled");
    }

    let waves = queue.advance_ms(10_000);
    assert_eq!(waves.len(), 11);
    assert_eq!(waves[0].air_gain_permille, MAX_GAIN_PERMILLE);
    assert_eq!(waves[0].lowpass_cutoff_hz, MAX_LOWPASS_CUTOFF_HZ);

    let mut prev_gain = MAX_GAIN_PERMILLE;
    let mut prev_cutoff = MAX_LOWPASS_CUTOFF_HZ;
    for wave in &waves {
        assert!(wave.air_gain_permille <= prev_gain);
        assert!(wave.lowpass_cutoff_hz <= prev_cutoff);
        assert!(wave.lowpass_cutoff_hz >= MIN_LOWPASS_CUTOFF_HZ);
        prev_gain = wave.air_gain_permille;
        prev_cutoff = wave.lowpass_cutoff_hz;
    }
    assert_eq!(waves.last().expect("last").air_gain_permille, 0);
    assert_eq!(
        waves.last().expect("last").lowpass_cutoff_hz,
        MIN_LOWPASS_CUTOFF_HZ
    );
}

#[test]
fn bounded_queue_eviction_tie_breakers_and_max_delay_culling() {
    let config = PropagationConfig {
        speed_of_sound_mm_s: 100_000,
        max_delay_ms: 5_000,
        max_pending_events: 3,
        air_absorption_per_100m_permille: 100,
        teleport_flush_distance_mm: 0,
    };
    let mut queue = SoundPropagationDelayQueue::new(config).expect("valid config");

    // Beyond max_delay_ms (500_100 mm / 100_000 mm/s = 5_001 ms > 5_000 ms) -> dropped.
    assert_eq!(
        queue
            .emit_sound(SoundCueId(999), Pos3Mm::new(500_100, 0, 0), 100)
            .expect("ok"),
        None
    );

    // Fill 3 slots:
    // seq 0: priority 10, arrival 4000ms
    // seq 1: priority 10, arrival 4000ms
    // seq 2: priority 20, arrival 4500ms
    let s0 = queue
        .emit_sound(SoundCueId(1), Pos3Mm::new(400_000, 0, 0), 10)
        .expect("ok")
        .expect("s0");
    let s1 = queue
        .emit_sound(SoundCueId(2), Pos3Mm::new(400_000, 0, 0), 10)
        .expect("ok")
        .expect("s1");
    let s2 = queue
        .emit_sound(SoundCueId(3), Pos3Mm::new(450_000, 0, 0), 20)
        .expect("ok")
        .expect("s2");

    // Lower priority than min (10) -> rejected.
    assert_eq!(
        queue
            .emit_sound(SoundCueId(4), Pos3Mm::new(100_000, 0, 0), 9)
            .expect("ok"),
        None
    );

    // Priority 15 >= min (10): victim is (priority=10, arrival=4000 DESC, seq ASC) => s0.
    let s3 = queue
        .emit_sound(SoundCueId(5), Pos3Mm::new(200_000, 0, 0), 15)
        .expect("ok")
        .expect("s3");
    assert_eq!(queue.pending_count(), 3);
    assert!(!queue.cancel_wave(s0));

    let all = queue.advance_ms(5_000);
    let seqs: Vec<DelayedSoundSeq> = all.iter().map(|w| w.seq).collect();
    assert_eq!(seqs, vec![s3, s1, s2]);
}

#[test]
fn listener_teleport_flushes_in_flight_waves_and_prevents_audio_burst() {
    let config = PropagationConfig {
        speed_of_sound_mm_s: 343_000,
        max_delay_ms: 10_000,
        max_pending_events: 16,
        air_absorption_per_100m_permille: 100,
        teleport_flush_distance_mm: 30_000,
    };
    let mut queue = SoundPropagationDelayQueue::new(config).expect("valid config");

    for idx in 0..4_u64 {
        let _ = queue
            .emit_sound(
                SoundCueId(idx),
                Pos3Mm::new(343_000 + (idx as i64) * 50_000, 0, 0),
                10,
            )
            .expect("ok")
            .expect("scheduled");
    }
    assert_eq!(queue.pending_count(), 4);

    // Movement < 30m keeps waves intact.
    assert_eq!(queue.set_listener_pos(Pos3Mm::new(29_999, 0, 0)), 0);
    assert_eq!(queue.pending_count(), 4);

    // Teleport >= 30m flushes all 4 pending waves.
    assert_eq!(queue.set_listener_pos(Pos3Mm::new(60_000, 0, 0)), 4);
    assert_eq!(queue.pending_count(), 0);
    assert!(queue.advance_ms(10_000).is_empty());
}

#[test]
fn invalid_config_and_extreme_coordinates_are_panic_free() {
    assert_eq!(
        SoundPropagationDelayQueue::new(PropagationConfig {
            speed_of_sound_mm_s: 0,
            ..PropagationConfig::default()
        }),
        Err(PropagationError::InvalidConfig)
    );
    assert_eq!(
        SoundPropagationDelayQueue::new(PropagationConfig {
            max_pending_events: 0,
            ..PropagationConfig::default()
        }),
        Err(PropagationError::InvalidConfig)
    );

    let mut queue = SoundPropagationDelayQueue::new(PropagationConfig {
        speed_of_sound_mm_s: 343_000,
        max_delay_ms: 10_000,
        max_pending_events: 4,
        air_absorption_per_100m_permille: 150,
        teleport_flush_distance_mm: 50_000,
    })
    .expect("valid config");

    assert_eq!(
        queue.set_listener_pos(Pos3Mm::new(i64::MIN, i64::MAX, i64::MIN)),
        0
    );
    let far = queue
        .emit_sound(
            SoundCueId(77),
            Pos3Mm::new(i64::MAX, i64::MIN, i64::MAX),
            10,
        )
        .expect("no error");
    assert!(far.is_none());
}

#[test]
fn state_hash_is_deterministic_and_pie_rollback_leaves_zero_residue() {
    let config = PropagationConfig {
        speed_of_sound_mm_s: 343_000,
        max_delay_ms: 10_000,
        max_pending_events: 16,
        air_absorption_per_100m_permille: 150,
        teleport_flush_distance_mm: 50_000,
    };

    let mut queue_a = SoundPropagationDelayQueue::new(config).expect("valid config");
    let mut queue_b = SoundPropagationDelayQueue::new(config).expect("valid config");
    assert_eq!(queue_a.state_hash(), queue_b.state_hash());

    // Capture baseline PIE snapshot.
    let baseline_hash = queue_a.state_hash();
    queue_a.capture_pie_snapshot();

    // Mutate both queues identically and assert bit-exact state_hash parity.
    for queue in [&mut queue_a, &mut queue_b] {
        let _ = queue.set_listener_pos(Pos3Mm::new(1_000, 2_000, 3_000));
        let s0 = queue
            .emit_sound(SoundCueId(10), Pos3Mm::new(101_000, 2_000, 3_000), 5)
            .expect("ok")
            .expect("s0");
        let _s1 = queue
            .emit_sound(SoundCueId(20), Pos3Mm::new(344_000, 2_000, 3_000), 8)
            .expect("ok")
            .expect("s1");
        assert!(queue.cancel_wave(s0));
        let _ = queue.advance_ms(250);
    }
    assert_eq!(queue_a.state_hash(), queue_b.state_hash());
    assert_ne!(queue_a.state_hash(), baseline_hash);

    // PIE reset and rollback restore must match baseline hash bit-for-bit.
    queue_a.reset_pie_state();
    assert_eq!(queue_a.state_hash(), baseline_hash);
    assert_eq!(queue_a.pending_count(), 0);
    assert_eq!(queue_a.current_time_ms(), 0);
    assert_eq!(queue_a.listener_pos(), Pos3Mm::ORIGIN);

    // Mutate again then restore_pie_snapshot().
    let _ = queue_a
        .emit_sound(SoundCueId(30), Pos3Mm::new(200_000, 0, 0), 9)
        .expect("ok");
    assert_ne!(queue_a.state_hash(), baseline_hash);

    queue_a.restore_pie_snapshot();
    assert_eq!(queue_a.state_hash(), baseline_hash);
    assert_eq!(queue_a.pending_count(), 0);
    assert_eq!(queue_a.current_time_ms(), 0);
    assert_eq!(queue_a.listener_pos(), Pos3Mm::ORIGIN);
    assert_eq!(queue_a.participant_name(), "sound_propagation_delay_queue");
}
