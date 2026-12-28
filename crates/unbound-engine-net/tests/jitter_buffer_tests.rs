use unbound_engine_core::PieParticipant;
use unbound_engine_net::{JitterBuffer, JitterBufferConfig, JitterPacket, JitterPushOutcome};

fn base_config() -> JitterBufferConfig {
    JitterBufferConfig {
        min_delay_ticks: 2,
        max_delay_ticks: 8,
        max_capacity: 16,
        late_drop_window_ticks: 4,
        step_up_threshold_milli: 500,
        step_down_threshold_milli: 1_000,
        step_down_hold_ticks: 4,
        ema_alpha_ppm: 250_000,
    }
}

#[test]
fn out_of_order_packets_are_reordered_strictly_by_sequence() {
    let mut buffer = JitterBuffer::new(base_config());

    // Arrive out of order: 3, 1, 4, 2 (base transit = 2, target delay = 2).
    assert_eq!(
        buffer.push(JitterPacket::new(3, 12, 14, "p3")),
        JitterPushOutcome::Accepted
    );
    assert_eq!(
        buffer.push(JitterPacket::new(1, 10, 14, "p1")),
        JitterPushOutcome::Accepted
    );
    assert_eq!(
        buffer.push(JitterPacket::new(4, 13, 15, "p4")),
        JitterPushOutcome::Accepted
    );
    assert_eq!(
        buffer.push(JitterPacket::new(2, 11, 15, "p2")),
        JitterPushOutcome::Accepted
    );

    let mut delivered = Vec::new();
    for tick in 10..=25 {
        for pkt in buffer.poll_ready(tick) {
            delivered.push((pkt.seq, pkt.payload));
        }
    }

    assert_eq!(delivered, vec![(1, "p1"), (2, "p2"), (3, "p3"), (4, "p4")]);
    assert!(buffer.is_empty());
    let stats = buffer.stats();
    assert_eq!(stats.received_count, 4);
    assert_eq!(stats.accepted_count, 4);
    assert_eq!(stats.delivered_count, 4);
    assert_eq!(stats.duplicate_dropped_count, 0);
    assert_eq!(stats.late_dropped_count, 0);
    assert_eq!(stats.full_dropped_count, 0);
    assert!(stats.out_of_order_count >= 2);
}

#[test]
fn sequence_wraparound_releases_in_logical_ascending_order() {
    let mut buffer = JitterBuffer::new(JitterBufferConfig {
        min_delay_ticks: 1,
        max_delay_ticks: 4,
        max_capacity: 16,
        late_drop_window_ticks: 6,
        ..JitterBufferConfig::default()
    });

    let seqs = [0u32, u32::MAX, 1u32, u32::MAX - 1];
    let send_ticks = [12u64, 11u64, 13u64, 10u64];
    for (&seq, &send_tick) in seqs.iter().zip(send_ticks.iter()) {
        assert_eq!(
            buffer.push(JitterPacket::new(seq, send_tick, 13, seq)),
            JitterPushOutcome::Accepted
        );
    }

    let mut released_seqs = Vec::new();
    for tick in 10..=20 {
        for pkt in buffer.poll_ready(tick) {
            released_seqs.push(pkt.seq);
        }
    }

    assert_eq!(released_seqs, vec![u32::MAX - 1, u32::MAX, 0, 1]);
    assert_eq!(buffer.next_expected_seq(), Some(2));
}

#[test]
fn duplicate_and_late_packet_drops_are_counted_precisely() {
    let mut buffer = JitterBuffer::new(JitterBufferConfig {
        min_delay_ticks: 2,
        max_delay_ticks: 6,
        max_capacity: 16,
        late_drop_window_ticks: 2,
        ..JitterBufferConfig::default()
    });

    // Accept seq 10 and 12 (skipping 11 to test gap + late arrival).
    assert_eq!(
        buffer.push(JitterPacket::new(10, 10, 10, 10u32)),
        JitterPushOutcome::Accepted
    );
    // Duplicate while still queued.
    assert_eq!(
        buffer.push(JitterPacket::new(10, 10, 11, 10u32)),
        JitterPushOutcome::DroppedDuplicate
    );
    assert_eq!(
        buffer.push(JitterPacket::new(12, 12, 12, 12u32)),
        JitterPushOutcome::Accepted
    );

    // Poll at tick 14: releases 10 and skips gap 11 to release 12.
    let released = buffer.poll_ready(14);
    let released_seqs: Vec<u32> = released.into_iter().map(|p| p.seq).collect();
    assert_eq!(released_seqs, vec![10, 12]);

    // Duplicate of already delivered packet 10.
    assert_eq!(
        buffer.push(JitterPacket::new(10, 10, 15, 10u32)),
        JitterPushOutcome::DroppedDuplicate
    );
    // Late arrival of skipped seq 11 (never delivered, below next_expected_seq = 13).
    assert_eq!(
        buffer.push(JitterPacket::new(11, 11, 15, 11u32)),
        JitterPushOutcome::DroppedLate
    );
    // Packet with newer seq 13 whose send_tick is way past late_drop_window at last_poll_tick 14.
    assert_eq!(
        buffer.push(JitterPacket::new(13, 1, 15, 13u32)),
        JitterPushOutcome::DroppedLate
    );

    let stats = buffer.stats();
    assert_eq!(stats.received_count, 6);
    assert_eq!(stats.accepted_count, 2);
    assert_eq!(stats.delivered_count, 2);
    assert_eq!(stats.duplicate_dropped_count, 2);
    assert_eq!(stats.late_dropped_count, 2);
    assert_eq!(stats.lost_gap_count, 1);
}

#[test]
fn adaptive_delay_steps_up_under_jitter_and_recovers_when_stable() {
    let mut buffer = JitterBuffer::new(JitterBufferConfig {
        min_delay_ticks: 1,
        max_delay_ticks: 8,
        max_capacity: 64,
        late_drop_window_ticks: 12,
        step_up_threshold_milli: 500,
        step_down_threshold_milli: 1_000,
        step_down_hold_ticks: 4,
        ema_alpha_ppm: 500_000,
    });

    assert_eq!(buffer.current_target_delay_ticks(), 1);

    // Inject strong transit-time jitter (alternating +0 and +6 ticks).
    for i in 0..8u32 {
        let send_tick = u64::from(i) * 2;
        let extra_delay = if i % 2 == 0 { 0 } else { 6 };
        let arrival_tick = send_tick + extra_delay;
        assert_eq!(
            buffer.push(JitterPacket::new(i, send_tick, arrival_tick, i)),
            JitterPushOutcome::Accepted
        );
    }

    let peak_delay = buffer.current_target_delay_ticks();
    assert!(
        peak_delay > 1,
        "expected target delay to step up under jitter, got {peak_delay}"
    );
    assert!(peak_delay <= 8);
    assert!(buffer.stats().estimated_jitter_milli_ticks > 0);

    // Drain queued packets, then feed steady zero-jitter stream so EMA decays and delay steps down.
    let _ = buffer.poll_ready(100);
    for i in 8..40u32 {
        let tick = 100 + u64::from(i);
        assert_eq!(
            buffer.push(JitterPacket::new(i, tick, tick, i)),
            JitterPushOutcome::Accepted
        );
        let _ = buffer.poll_ready(tick + 10);
    }

    let recovered_delay = buffer.current_target_delay_ticks();
    assert!(
        recovered_delay < peak_delay,
        "expected target delay to step down from {peak_delay}, got {recovered_delay}"
    );
    assert!(recovered_delay >= 1);
}

#[test]
fn boundary_conditions_zero_capacity_inverted_config_full_backpressure_and_backward_ticks_never_panic()
 {
    // 1. Zero-capacity buffer rejects all packets safely without panicking.
    let mut zero_cap = JitterBuffer::new(JitterBufferConfig {
        max_capacity: 0,
        ..JitterBufferConfig::default()
    });
    assert!(zero_cap.poll_ready(0).is_empty());
    assert_eq!(
        zero_cap.push(JitterPacket::new(1, 1, 1, 42u32)),
        JitterPushOutcome::DroppedQueueFull
    );
    assert_eq!(zero_cap.stats().full_dropped_count, 1);
    assert!(zero_cap.is_empty());

    // 2. Inverted min/max config is sanitized safely.
    let mut inverted = JitterBuffer::new(JitterBufferConfig {
        min_delay_ticks: 10,
        max_delay_ticks: 3,
        max_capacity: 2,
        ..JitterBufferConfig::default()
    });
    assert_eq!(inverted.config().min_delay_ticks, 3);
    assert_eq!(inverted.config().max_delay_ticks, 10);
    assert_eq!(inverted.current_target_delay_ticks(), 3);

    // 3. Queue-full backpressure rejects excess packets cleanly.
    assert_eq!(
        inverted.push(JitterPacket::new(1, 10, 10, 1u32)),
        JitterPushOutcome::Accepted
    );
    assert_eq!(
        inverted.push(JitterPacket::new(2, 11, 11, 2u32)),
        JitterPushOutcome::Accepted
    );
    assert_eq!(
        inverted.push(JitterPacket::new(3, 12, 12, 3u32)),
        JitterPushOutcome::DroppedQueueFull
    );
    assert_eq!(inverted.len(), 2);
    assert_eq!(inverted.stats().full_dropped_count, 1);

    // 4. Backward arrival_tick and backward poll_ready tick are counted and never panic.
    let _ = inverted.poll_ready(20);
    assert!(inverted.poll_ready(15).is_empty());
    assert_eq!(
        inverted.push(JitterPacket::new(4, 20, 5, 4u32)),
        JitterPushOutcome::Accepted
    );
    assert_eq!(inverted.stats().backward_tick_count, 2);
}

#[test]
fn deterministic_state_hash_matches_across_identical_runs_and_diverges_on_mutation() {
    let cfg = base_config();
    let mut a = JitterBuffer::new(cfg);
    let mut b = JitterBuffer::new(cfg);
    assert_eq!(a.state_hash(), b.state_hash());

    let inputs = [
        JitterPacket::new(2, 11, 14, 20u32),
        JitterPacket::new(1, 10, 13, 10u32),
        JitterPacket::new(2, 11, 14, 20u32),
        JitterPacket::new(3, 12, 17, 30u32),
    ];

    for pkt in &inputs {
        let oa = a.push(pkt.clone());
        let ob = b.push(pkt.clone());
        assert_eq!(oa, ob);
        assert_eq!(a.state_hash(), b.state_hash());
    }

    let ra = a.poll_ready(16);
    let rb = b.poll_ready(16);
    assert_eq!(ra, rb);
    assert_eq!(a.state_hash(), b.state_hash());

    // Diverge buffer B with an extra packet and verify hash changes.
    assert_eq!(
        b.push(JitterPacket::new(4, 13, 18, 40u32)),
        JitterPushOutcome::Accepted
    );
    assert_ne!(a.state_hash(), b.state_hash());
}

#[test]
fn pie_participant_snapshot_restore_and_reset_leave_zero_residue() {
    let cfg = base_config();
    let fresh: JitterBuffer<u32> = JitterBuffer::new(cfg);
    let fresh_hash = fresh.state_hash();

    let mut buffer = JitterBuffer::new(cfg);
    assert_eq!(buffer.participant_name(), "net_jitter_buffer");

    // Seed baseline pre-PIE state and capture PIE snapshot.
    assert_eq!(
        buffer.push(JitterPacket::new(1, 10, 12, 100u32)),
        JitterPushOutcome::Accepted
    );
    let pre_pie_hash = PieParticipant::state_hash(&buffer);
    assert_ne!(pre_pie_hash, fresh_hash);
    buffer.capture_pie_snapshot();

    // Mutate heavily during PIE session (out-of-order, duplicate, late, poll, backward tick).
    assert_eq!(
        buffer.push(JitterPacket::new(3, 12, 18, 300u32)),
        JitterPushOutcome::Accepted
    );
    assert_eq!(
        buffer.push(JitterPacket::new(1, 10, 12, 100u32)),
        JitterPushOutcome::DroppedDuplicate
    );
    let _ = buffer.poll_ready(30);
    let _ = buffer.poll_ready(5);
    assert_ne!(PieParticipant::state_hash(&buffer), pre_pie_hash);

    // Restore PIE snapshot -> bit-exact state_hash restoration.
    buffer.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&buffer), pre_pie_hash);
    assert_eq!(buffer.len(), 1);
    assert_eq!(buffer.stats().received_count, 1);
    assert_eq!(buffer.stats().duplicate_dropped_count, 0);
    assert_eq!(buffer.stats().backward_tick_count, 0);

    // Reset PIE state -> zero residue, bit-exact match with a freshly constructed buffer.
    buffer.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&buffer), fresh_hash);
    assert!(buffer.is_empty());
    assert_eq!(buffer.stats(), fresh.stats());
    assert_eq!(buffer.next_expected_seq(), None);
}
