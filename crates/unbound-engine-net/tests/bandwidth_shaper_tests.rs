use unbound_engine_net::{
    BandwidthControlError, CongestionConfig, CongestionLevel, CongestionSample,
    NetworkBandwidthConfig, NetworkBandwidthController, PPM_SCALE, PacketPriority, PacketRequest,
    PrioritySchedulerConfig, TokenBucketConfig,
};

fn build_constrained_controller() -> NetworkBandwidthController {
    let cfg = NetworkBandwidthConfig {
        shaper: TokenBucketConfig {
            rate_bytes_per_sec: 12_000, // 200 bytes/tick at 60 Hz
            tick_rate_hz: 60,
            burst_cap_bytes: 1_200,
            max_mtu_bytes: 600,
            initial_tokens_bytes: 0,
        },
        scheduler: PrioritySchedulerConfig {
            max_queue_packets: 64,
            max_datagrams_per_tick: 4,
            datagram_header_bytes: 16,
            packet_header_bytes: 4,
            aging_weight_per_tick: 50,
            max_aging_bonus: 600,
            ..PrioritySchedulerConfig::default()
        },
        congestion: CongestionConfig {
            min_rate_bytes_per_sec: 6_000,
            max_rate_bytes_per_sec: 24_000,
            initial_rate_bytes_per_sec: 12_000,
            additive_increase_bytes_per_sec: 3_000,
            congested_decrease_ppm: 750_000,
            severe_decrease_ppm: 500_000,
            recovery_cooldown_ticks: 5,
            ..CongestionConfig::default()
        },
    };
    NetworkBandwidthController::new(cfg).expect("valid constrained config")
}

#[test]
fn saturated_priority_preemption_dispatches_higher_tiers_first() {
    let mut ctrl = build_constrained_controller();
    // Enqueue 4 packets of 180B payload each (+4B pkt hdr = 184B; +16B dg hdr = 200B per datagram).
    // One tick refills 200B, so only 1 packet can leave per tick.
    ctrl.enqueue(
        0,
        PacketRequest::new(1, PacketPriority::Unreliable, vec![1; 180]),
    )
    .unwrap();
    ctrl.enqueue(
        0,
        PacketRequest::new(2, PacketPriority::StateDelta, vec![2; 180]),
    )
    .unwrap();
    ctrl.enqueue(
        0,
        PacketRequest::new(3, PacketPriority::Reliable, vec![3; 180]),
    )
    .unwrap();
    ctrl.enqueue(
        0,
        PacketRequest::new(4, PacketPriority::Critical, vec![4; 180]),
    )
    .unwrap();

    let mut dispatched = Vec::new();
    for tick in 1..=4 {
        let batch = ctrl.tick(tick);
        assert_eq!(batch.datagrams.len(), 1);
        assert_eq!(batch.total_wire_bytes, 200);
        dispatched.push(batch.datagrams[0].packets[0].priority);
    }
    assert_eq!(
        dispatched,
        vec![
            PacketPriority::Critical,
            PacketPriority::Reliable,
            PacketPriority::StateDelta,
            PacketPriority::Unreliable,
        ]
    );
}

#[test]
fn anti_starvation_aging_promotes_old_unreliable_over_fresh_critical() {
    let mut ctrl = build_constrained_controller();

    // Enqueue one Unreliable packet at tick 0 (base weight 100).
    let starved_seq = ctrl
        .enqueue(
            0,
            PacketRequest::new(9, PacketPriority::Unreliable, vec![0xEE; 180]),
        )
        .unwrap();

    // Every tick from 1..=12, inject a fresh Critical packet (base weight 400).
    // Aging is 50/tick, capped at 600. By tick 7, Unreliable has score 100 + 7*50 = 450 > 400.
    let mut observed_starved_tick = None;
    for tick in 1..=12 {
        ctrl.enqueue(
            tick,
            PacketRequest::new(1, PacketPriority::Critical, vec![0xCC; 180]),
        )
        .unwrap();
        let batch = ctrl.tick(tick);
        assert_eq!(batch.total_packets, 1);
        if batch.datagrams[0].packets[0].sequence == starved_seq {
            observed_starved_tick = Some(tick);
            break;
        }
    }

    let served_tick = observed_starved_tick.expect("aged unreliable packet must not starve");
    assert_eq!(served_tick, 7);
}

#[test]
fn loss_and_jitter_trigger_aimd_backoff_cooldown_and_smooth_recovery() {
    let mut ctrl = build_constrained_controller();
    let initial_rate = ctrl.congestion().current_rate_bytes_per_sec();
    assert_eq!(initial_rate, 12_000);

    // 1. Moderate loss (4%) triggers Congested -> 75% rate (9_000 B/s) + 5-tick cooldown.
    let d1 = ctrl
        .on_congestion_sample(CongestionSample {
            tick: 10,
            loss_rate_ppm: 40_000,
            rtt_us: 40_000,
            rtt_jitter_us: 5_000,
        })
        .unwrap();
    assert_eq!(d1.level, CongestionLevel::Congested);
    assert!(d1.backoff_triggered);
    assert_eq!(d1.new_rate_bytes_per_sec, 9_000);
    assert_eq!(ctrl.shaper().current_rate_bytes_per_sec(), 9_000);
    assert!(d1.in_recovery_cooldown);
    assert_eq!(d1.cooldown_remaining_ticks, 5);

    // 2. Clear sample during cooldown (tick 12 < 15) must NOT increase rate yet.
    let d2 = ctrl
        .on_congestion_sample(CongestionSample {
            tick: 12,
            loss_rate_ppm: 0,
            rtt_us: 30_000,
            rtt_jitter_us: 2_000,
        })
        .unwrap();
    assert!(!d2.additive_increase_applied);
    assert_eq!(d2.new_rate_bytes_per_sec, 9_000);
    assert!(d2.in_recovery_cooldown);

    // 3. Consecutive clean samples after cooldown smoothly decay EWMA loss (Congested -> Elevated -> Clear)
    // and then apply additive recovery (+3_000 B/s per clear sample).
    let mut reached_clear_recovery = false;
    let mut last_tick = 15_u64;
    for tick in 15..=24 {
        last_tick = tick;
        let d = ctrl
            .on_congestion_sample(CongestionSample {
                tick,
                loss_rate_ppm: 0,
                rtt_us: 25_000,
                rtt_jitter_us: 1_000,
            })
            .unwrap();
        if d.level == CongestionLevel::Clear && d.additive_increase_applied {
            assert_eq!(d.new_rate_bytes_per_sec, 12_000);
            reached_clear_recovery = true;
            break;
        }
    }
    assert!(
        reached_clear_recovery,
        "consecutive clean samples after cooldown must recover to Clear and increase rate"
    );

    // 4. Rising RTT jitter trend without packet loss triggers congestion backoff.
    let _ = ctrl
        .on_congestion_sample(CongestionSample {
            tick: last_tick + 1,
            loss_rate_ppm: 0,
            rtt_us: 30_000,
            rtt_jitter_us: 4_000,
        })
        .unwrap();
    let _ = ctrl
        .on_congestion_sample(CongestionSample {
            tick: last_tick + 2,
            loss_rate_ppm: 0,
            rtt_us: 35_000,
            rtt_jitter_us: 10_000,
        })
        .unwrap();
    let d_jitter = ctrl
        .on_congestion_sample(CongestionSample {
            tick: last_tick + 3,
            loss_rate_ppm: 0,
            rtt_us: 48_000,
            rtt_jitter_us: 18_000,
        })
        .unwrap();
    assert!(d_jitter.jitter_trend_rising);
    assert_eq!(d_jitter.level, CongestionLevel::Congested);
    assert!(d_jitter.backoff_triggered);
    assert!(d_jitter.new_rate_bytes_per_sec < d_jitter.previous_rate_bytes_per_sec);

    let snap = ctrl.metrics(last_tick + 3);
    assert_eq!(snap.backoff_count, 2);
    assert!(snap.recovery_increase_count >= 1);
}

#[test]
fn multi_datagram_mtu_slicing_respects_per_frame_mtu_and_budget() {
    let mut cfg = NetworkBandwidthConfig::default();
    cfg.shaper.rate_bytes_per_sec = 120_000; // 2000 B/tick at 60 Hz
    cfg.shaper.burst_cap_bytes = 4_000;
    cfg.shaper.max_mtu_bytes = 500;
    cfg.shaper.initial_tokens_bytes = 0;
    cfg.scheduler.max_datagrams_per_tick = 4;
    cfg.scheduler.datagram_header_bytes = 12;
    cfg.scheduler.packet_header_bytes = 4;
    cfg.congestion.initial_rate_bytes_per_sec = 120_000;

    let mut ctrl = NetworkBandwidthController::new(cfg).unwrap();
    // 6 packets of 200B payload (+4B pkt hdr = 204B each).
    // Each datagram has 12B hdr: 12 + 2*204 = 420B <= 500B MTU (3rd would be 624 > 500).
    // So 6 packets pack into 3 datagrams of 420B = 1260B total <= 2000B tick budget.
    for i in 0..6_u16 {
        ctrl.enqueue(
            0,
            PacketRequest::new(i, PacketPriority::StateDelta, vec![i as u8; 200]),
        )
        .unwrap();
    }

    let batch = ctrl.tick(1);
    assert_eq!(batch.datagrams.len(), 3);
    assert_eq!(batch.total_packets, 6);
    assert_eq!(batch.total_wire_bytes, 1_260);
    for (idx, frame) in batch.datagrams.iter().enumerate() {
        assert_eq!(frame.frame_index, idx);
        assert_eq!(frame.total_wire_bytes, 420);
        assert!(frame.total_wire_bytes <= 500);
        assert_eq!(frame.packets.len(), 2);
    }
    assert_eq!(batch.remaining_budget_bytes, 740);
}

#[test]
fn severe_congestion_escalates_during_cooldown_and_clamps_to_min_rate() {
    let mut ctrl = build_constrained_controller();
    // First trigger Congested (12_000 -> 9_000) with 5-tick cooldown.
    let d1 = ctrl
        .on_congestion_sample(CongestionSample {
            tick: 1,
            loss_rate_ppm: 40_000,
            rtt_us: 30_000,
            rtt_jitter_us: 5_000,
        })
        .unwrap();
    assert_eq!(d1.level, CongestionLevel::Congested);
    assert_eq!(d1.new_rate_bytes_per_sec, 9_000);

    // Immediate escalation to Severe at tick 2 (still inside cooldown) cuts 50% clamped to min_rate 6_000.
    let d2 = ctrl
        .on_congestion_sample(CongestionSample {
            tick: 2,
            loss_rate_ppm: 150_000,
            rtt_us: 120_000,
            rtt_jitter_us: 90_000,
        })
        .unwrap();
    assert_eq!(d2.level, CongestionLevel::Severe);
    assert!(d2.backoff_triggered);
    assert_eq!(d2.new_rate_bytes_per_sec, 6_000);
    assert_eq!(ctrl.shaper().current_rate_bytes_per_sec(), 6_000);
}

#[test]
fn ttl_expiration_oversized_and_queue_full_are_tracked_in_metrics() {
    let mut cfg = NetworkBandwidthConfig::default();
    cfg.shaper.max_mtu_bytes = 256;
    cfg.shaper.burst_cap_bytes = 512;
    cfg.shaper.initial_tokens_bytes = 256;
    cfg.scheduler.max_queue_packets = 2;
    cfg.scheduler.datagram_header_bytes = 16;
    cfg.scheduler.packet_header_bytes = 8;

    let mut ctrl = NetworkBandwidthController::new(cfg).unwrap();

    // Oversized packet: 233 + 24 = 257 > 256
    assert!(matches!(
        ctrl.enqueue(
            0,
            PacketRequest::new(1, PacketPriority::Reliable, vec![0; 233]),
        ),
        Err(BandwidthControlError::PayloadExceedsMtu { .. })
    ));

    // Fill queue capacity (2 packets), one with short TTL=2
    ctrl.enqueue(
        0,
        PacketRequest::new(1, PacketPriority::Unreliable, vec![1; 50]).with_max_age_ticks(2),
    )
    .unwrap();
    ctrl.enqueue(
        0,
        PacketRequest::new(2, PacketPriority::Reliable, vec![2; 50]),
    )
    .unwrap();

    // Third packet hits QueueFull
    assert!(matches!(
        ctrl.enqueue(
            0,
            PacketRequest::new(3, PacketPriority::Critical, vec![3; 50]),
        ),
        Err(BandwidthControlError::QueueFull { capacity: 2, .. })
    ));

    // Tick at 5 expires the TTL=2 packet before dispatch; reliable packet is sent.
    let batch = ctrl.tick(5);
    assert_eq!(batch.expired_dropped, 1);
    assert_eq!(batch.total_packets, 1);
    assert_eq!(batch.datagrams[0].packets[0].channel_id, 2);

    let snap = ctrl.metrics(5);
    assert_eq!(snap.dropped_oversized, 1);
    assert_eq!(snap.dropped_queue_full, 1);
    assert_eq!(snap.dropped_expired, 1);
    assert_eq!(snap.dropped_packets, 3);
    assert!(snap.effective_utilization_ppm > 0);
    assert!(snap.effective_utilization_ppm <= PPM_SCALE);
}

#[test]
fn dual_run_determinism_and_pie_reset_isolation_match_bit_for_bit() {
    fn run_workload(ctrl: &mut NetworkBandwidthController) -> (Vec<[u8; 32]>, Vec<usize>) {
        let mut hashes = Vec::new();
        let mut sent_bytes = Vec::new();
        for tick in 1..=40_u64 {
            let prio = match tick % 4 {
                0 => PacketPriority::Critical,
                1 => PacketPriority::Reliable,
                2 => PacketPriority::StateDelta,
                _ => PacketPriority::Unreliable,
            };
            let _ = ctrl.enqueue(
                tick,
                PacketRequest::new((tick % 5) as u16, prio, vec![(tick & 0xFF) as u8; 120]),
            );
            if tick % 5 == 0 {
                let loss = if tick == 15 {
                    50_000
                } else if tick == 25 {
                    120_000
                } else {
                    0
                };
                let jitter = if tick == 25 { 85_000 } else { 4_000 };
                ctrl.on_congestion_sample(CongestionSample {
                    tick,
                    loss_rate_ppm: loss,
                    rtt_us: 30_000 + jitter,
                    rtt_jitter_us: jitter,
                })
                .unwrap();
            }
            let batch = ctrl.tick(tick);
            sent_bytes.push(batch.total_wire_bytes);
            hashes.push(ctrl.state_hash());
        }
        (hashes, sent_bytes)
    }

    let mut run_a = build_constrained_controller();
    let mut run_b = build_constrained_controller();

    let (hashes_a, bytes_a) = run_workload(&mut run_a);
    let (hashes_b, bytes_b) = run_workload(&mut run_b);
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(bytes_a, bytes_b);

    // PIE reset isolation: resetting run_a and re-running produces identical trace.
    run_a.reset();
    let (hashes_after_reset, bytes_after_reset) = run_workload(&mut run_a);
    assert_eq!(hashes_after_reset, hashes_a);
    assert_eq!(bytes_after_reset, bytes_a);
}
