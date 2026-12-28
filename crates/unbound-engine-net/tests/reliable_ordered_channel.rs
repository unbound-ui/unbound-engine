use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    ChannelConfig, ChannelError, ChannelEvent, ChannelHealth, ChannelId, FragmentIndex, MessageSeq,
    RELIABLE_ORDERED_CHANNEL_HASH_DOMAIN, ReliableOrderedChannelMux, WirePacket,
};

/// Deterministic SplitMix64 PRNG for reproducible loss, reorder, and duplication tests.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_percent(&mut self) -> u64 {
        self.next_u64() % 100
    }
}

fn make_payload(channel: u8, index: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let v = (usize::from(channel) * 31)
                .wrapping_add(index * 17)
                .wrapping_add(i * 13);
            (v & 0xff) as u8
        })
        .collect()
}

#[test]
fn thirty_percent_loss_reorder_and_duplication_delivers_all_messages_in_order() {
    let config = ChannelConfig {
        max_payload_bytes: 8_192,
        mtu_fragment_bytes: 64,
        send_window_size: 32,
        recv_window_size: 32,
        rto_ticks: 4,
        max_retransmits: 20,
        max_channels: 8,
    };

    let mut sender = ReliableOrderedChannelMux::new(config).expect("valid config");
    let mut receiver = ReliableOrderedChannelMux::new(config).expect("valid config");
    let mut rng = SplitMix64::new(0x754_2026_1228);

    let channels = [ChannelId::new(0), ChannelId::new(1), ChannelId::new(2)];
    let messages_per_channel = 24usize;

    let mut expected: BTreeMap<ChannelId, Vec<Vec<u8>>> = BTreeMap::new();
    let mut delivered: BTreeMap<ChannelId, Vec<Vec<u8>>> = BTreeMap::new();
    let mut next_to_send: BTreeMap<ChannelId, usize> = BTreeMap::new();
    for &ch in &channels {
        expected.insert(ch, Vec::new());
        delivered.insert(ch, Vec::new());
        next_to_send.insert(ch, 0);
    }

    // In-flight simulated wire queue keyed by delivery tick for deterministic reordering.
    let mut wire_queue: BTreeMap<u64, Vec<WirePacket>> = BTreeMap::new();

    for tick in 0u64..800 {
        // Enqueue new messages when window allows (mix of small and multi-fragment payloads).
        for &ch in &channels {
            let idx = next_to_send[&ch];
            if idx < messages_per_channel && sender.in_flight_count(ch) < 16 {
                let size = match idx % 4 {
                    0 => 20,
                    1 => 64,
                    2 => 185, // 3 fragments
                    _ => 320, // 5 fragments
                };
                let payload = make_payload(ch.raw(), idx, size);
                let packets = sender
                    .send_message(ch, &payload, tick)
                    .expect("send within window");
                expected.get_mut(&ch).unwrap().push(payload);
                next_to_send.insert(ch, idx + 1);

                for pkt in packets {
                    // 30% deterministic packet loss
                    if rng.next_percent() < 30 {
                        continue;
                    }
                    // Random 0..=5 tick delay for reordering
                    let delay = rng.next_u64() % 6;
                    wire_queue
                        .entry(tick + delay)
                        .or_default()
                        .push(pkt.clone());
                    // 20% deterministic duplication
                    if rng.next_percent() < 20 {
                        let dup_delay = delay + 1 + (rng.next_u64() % 3);
                        wire_queue.entry(tick + dup_delay).or_default().push(pkt);
                    }
                }
            }
        }

        // Poll retransmissions on sender
        let retransmits = sender.poll_retransmits(tick);
        for pkt in retransmits {
            if rng.next_percent() < 30 {
                continue;
            }
            let delay = rng.next_u64() % 4;
            wire_queue.entry(tick + delay).or_default().push(pkt);
        }

        // Deliver packets scheduled for this tick in reversed order to amplify out-of-order stress.
        if let Some(mut batch) = wire_queue.remove(&tick) {
            batch.reverse();
            for pkt in batch {
                let ch = pkt.channel_id;
                let outcome = receiver.receive_packet(pkt).expect("valid wire packet");
                delivered.get_mut(&ch).unwrap().extend(outcome.delivered);
            }
        }

        // Sync receiver ACK/SACK state back to sender (simulating periodic feedback, also subject to loss).
        for &ch in &channels {
            if rng.next_percent() < 30 {
                continue;
            }
            if let Some(ack) = receiver.ack_state(ch) {
                sender
                    .apply_ack(ch, ack.ack_base, ack.sack_bitmap)
                    .expect("valid ack");
            }
        }

        let all_done = channels.iter().all(|ch| {
            delivered[ch].len() == messages_per_channel && sender.in_flight_count(*ch) == 0
        });
        if all_done {
            break;
        }
    }

    for &ch in &channels {
        assert_eq!(
            delivered[&ch], expected[&ch],
            "channel {ch} must deliver all {messages_per_channel} messages in exact order"
        );
        assert_eq!(sender.in_flight_count(ch), 0);
        assert_eq!(receiver.buffered_recv_count(ch), 0);
        assert_eq!(sender.channel_health(ch), Some(ChannelHealth::Active));
    }

    let sender_stats = sender.aggregate_stats();
    let recv_stats = receiver.aggregate_stats();
    assert!(
        sender_stats.packets_retransmitted > 0,
        "30% loss must trigger retransmissions"
    );
    assert!(
        recv_stats.duplicate_packets > 0,
        "duplication + retransmit must exercise duplicate handling"
    );
    assert!(
        recv_stats.out_of_order_buffer_peak > 0,
        "reordering must exercise out-of-order reassembly buffer"
    );
    assert_eq!(recv_stats.dropped_malformed, 0);
    assert_eq!(recv_stats.dropped_out_of_window, 0);
}

#[test]
fn cross_channel_head_of_line_blocking_isolation() {
    let config = ChannelConfig {
        mtu_fragment_bytes: 32,
        ..ChannelConfig::default()
    };
    let mut sender = ReliableOrderedChannelMux::new(config).expect("valid config");
    let mut receiver = ReliableOrderedChannelMux::new(config).expect("valid config");

    let ch_state = ChannelId::new(0);
    let ch_rpc = ChannelId::new(1);
    let ch_chat = ChannelId::new(2);

    // Send 3 messages on Channel 0, but hold back seq=0 to simulate head-of-line loss.
    let ch0_m0 = sender.send_message(ch_state, b"state-0", 0).unwrap();
    let ch0_m1 = sender.send_message(ch_state, b"state-1", 0).unwrap();
    let ch0_m2 = sender.send_message(ch_state, b"state-2", 0).unwrap();

    // Deliver seq=1 and seq=2 on Channel 0 without seq=0 -> must buffer, NOT deliver.
    let out1 = receiver.receive_packet(ch0_m1[0].clone()).unwrap();
    assert!(out1.delivered.is_empty());
    assert_eq!(out1.ack_base, MessageSeq::new(0));
    assert_eq!(out1.sack_bitmap, 1u64 << 0); // seq 1 = ack_base + 1

    let out2 = receiver.receive_packet(ch0_m2[0].clone()).unwrap();
    assert!(out2.delivered.is_empty());
    assert_eq!(out2.ack_base, MessageSeq::new(0));
    assert_eq!(out2.sack_bitmap, (1u64 << 0) | (1u64 << 1)); // seq 1 and seq 2

    // Meanwhile, Channel 1 (RPC) and Channel 2 (Chat) must deliver immediately with zero HoL blocking!
    let rpc_payload = make_payload(1, 0, 80); // 3 fragments
    let rpc_frags = sender.send_message(ch_rpc, &rpc_payload, 1).unwrap();
    assert_eq!(rpc_frags.len(), 3);
    // Deliver RPC fragments out of order: 2, 0, 1
    assert!(
        receiver
            .receive_packet(rpc_frags[2].clone())
            .unwrap()
            .delivered
            .is_empty()
    );
    assert!(
        receiver
            .receive_packet(rpc_frags[0].clone())
            .unwrap()
            .delivered
            .is_empty()
    );
    let rpc_out = receiver.receive_packet(rpc_frags[1].clone()).unwrap();
    assert_eq!(rpc_out.delivered, vec![rpc_payload]);

    let chat_pkts = sender.send_message(ch_chat, b"hello world", 1).unwrap();
    let chat_out = receiver.receive_packet(chat_pkts[0].clone()).unwrap();
    assert_eq!(chat_out.delivered, vec![b"hello world".to_vec()]);

    // Channel 0 is still buffered waiting on seq=0.
    assert_eq!(receiver.buffered_recv_count(ch_state), 2);

    // Apply SACK bitmap to sender on Channel 0 -> seq=1 and seq=2 are SACKed,
    // so poll_retransmits must ONLY retransmit seq=0!
    let newly_acked = sender
        .apply_ack(ch_state, out2.ack_base, out2.sack_bitmap)
        .unwrap();
    assert_eq!(newly_acked, 2);

    let retrans = sender.poll_retransmits(u64::from(config.rto_ticks));
    let ch0_retrans: Vec<&WirePacket> = retrans
        .iter()
        .filter(|p| p.channel_id == ch_state)
        .collect();
    assert_eq!(ch0_retrans.len(), 1);
    assert_eq!(ch0_retrans[0].seq, MessageSeq::new(0));

    // Now deliver missing seq=0 on Channel 0 -> all 3 messages flush in exact order.
    let flush = receiver.receive_packet(ch0_m0[0].clone()).unwrap();
    assert_eq!(
        flush.delivered,
        vec![
            b"state-0".to_vec(),
            b"state-1".to_vec(),
            b"state-2".to_vec()
        ]
    );
    assert_eq!(flush.ack_base, MessageSeq::new(3));
    assert_eq!(flush.sack_bitmap, 0);
}

#[test]
fn poll_retransmits_deterministic_ordering_and_disconnect_degradation() {
    let config = ChannelConfig {
        mtu_fragment_bytes: 16,
        rto_ticks: 5,
        max_retransmits: 2,
        ..ChannelConfig::default()
    };
    let mut mux = ReliableOrderedChannelMux::new(config).expect("valid config");

    // Open and send in reverse channel order (ch 5, then ch 1) with multi-fragment payloads.
    mux.send_message(ChannelId::new(5), &make_payload(5, 0, 40), 0)
        .unwrap(); // 3 frags, seq 0
    mux.send_message(ChannelId::new(1), &make_payload(1, 0, 32), 0)
        .unwrap(); // 2 frags, seq 0
    mux.send_message(ChannelId::new(1), &make_payload(1, 1, 20), 0)
        .unwrap(); // 2 frags, seq 1

    // Before RTO (tick 4): nothing due.
    assert!(mux.poll_retransmits(4).is_empty());

    // First retransmit at tick 5: must be strictly ordered (channel_id ASC, seq ASC, frag_idx ASC).
    let r1 = mux.poll_retransmits(5);
    let keys: Vec<(u8, u32, u16)> = r1
        .iter()
        .map(|p| (p.channel_id.raw(), p.seq.raw(), p.frag_idx.raw()))
        .collect();
    assert_eq!(
        keys,
        vec![
            (1, 0, 0),
            (1, 0, 1),
            (1, 1, 0),
            (1, 1, 1),
            (5, 0, 0),
            (5, 0, 1),
            (5, 0, 2),
        ]
    );

    // Second retransmit at tick 10 (retransmit_count becomes 2 == max_retransmits).
    let r2 = mux.poll_retransmits(10);
    assert_eq!(r2.len(), 7);
    assert!(mux.pending_events().is_empty());

    // Ack channel 5 so only channel 1 times out on next RTO!
    mux.apply_ack(ChannelId::new(5), MessageSeq::new(1), 0)
        .unwrap();

    // Third timeout at tick 15: channel 1 exceeds max_retransmits -> disconnects & drops send queue.
    let batch = mux.poll_retransmits_with_events(15);
    assert!(batch.packets.is_empty());
    assert_eq!(
        batch.events,
        vec![ChannelEvent::Disconnected {
            channel_id: ChannelId::new(1),
            seq: MessageSeq::new(0),
            frag_idx: FragmentIndex::new(0),
            retransmits: 2,
            tick: 15,
        }]
    );
    assert_eq!(
        mux.channel_health(ChannelId::new(1)),
        Some(ChannelHealth::Disconnected)
    );
    assert_eq!(mux.in_flight_count(ChannelId::new(1)), 0);
    assert!(matches!(
        mux.send_message(ChannelId::new(1), b"blocked", 16),
        Err(ChannelError::ChannelDisconnected { channel_id }) if channel_id == ChannelId::new(1)
    ));

    // Channel 5 remains healthy and unaffected!
    assert_eq!(
        mux.channel_health(ChannelId::new(5)),
        Some(ChannelHealth::Active)
    );
    assert!(
        mux.send_message(ChannelId::new(5), b"still works", 16)
            .is_ok()
    );
}

#[test]
fn malformed_and_out_of_window_packets_never_panic_or_leak_memory() {
    let config = ChannelConfig {
        max_payload_bytes: 100,
        mtu_fragment_bytes: 32,
        send_window_size: 8,
        recv_window_size: 8,
        rto_ticks: 5,
        max_retransmits: 3,
        max_channels: 2,
    };
    let mut mux = ReliableOrderedChannelMux::new(config).expect("valid config");
    let ch = ChannelId::new(0);

    // 1. frag_total == 0
    let zero_total = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(0),
        frag_idx: FragmentIndex::new(0),
        frag_total: 0,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![1, 2, 3],
    };
    assert!(matches!(
        mux.receive_packet(zero_total),
        Err(ChannelError::MalformedPacket { .. })
    ));

    // 2. frag_idx >= frag_total
    let bad_idx = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(0),
        frag_idx: FragmentIndex::new(2),
        frag_total: 2,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![1, 2, 3],
    };
    assert!(matches!(
        mux.receive_packet(bad_idx),
        Err(ChannelError::MalformedPacket { .. })
    ));

    // 3. payload > mtu_fragment_bytes
    let oversize_frag = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(0),
        frag_idx: FragmentIndex::new(0),
        frag_total: 1,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![0xAA; 33],
    };
    assert!(matches!(
        mux.receive_packet(oversize_frag),
        Err(ChannelError::MalformedPacket { .. })
    ));

    // 4. frag_total > ceil(max_payload_bytes / mtu_fragment_bytes) (ceil(100/32) = 4)
    let too_many_frags = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(0),
        frag_idx: FragmentIndex::new(0),
        frag_total: 5,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![1],
    };
    assert!(matches!(
        mux.receive_packet(too_many_frags),
        Err(ChannelError::MalformedPacket { .. })
    ));

    // 5. Out-of-window sequence numbers (ahead and wrapped far behind)
    let ahead = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(8),
        frag_idx: FragmentIndex::new(0),
        frag_total: 1,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![1],
    };
    assert!(matches!(
        mux.receive_packet(ahead),
        Err(ChannelError::SequenceOutOfWindow { .. })
    ));

    let wrapped_far_behind = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(u32::MAX - 50),
        frag_idx: FragmentIndex::new(0),
        frag_total: 1,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![1],
    };
    assert!(matches!(
        mux.receive_packet(wrapped_far_behind),
        Err(ChannelError::SequenceOutOfWindow { .. })
    ));

    // 6. Conflicting frag_total and reassembly payload overflow
    let valid_f0 = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(0),
        frag_idx: FragmentIndex::new(0),
        frag_total: 4,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![1; 32],
    };
    assert!(mux.receive_packet(valid_f0).is_ok());

    let conflict_f1 = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(0),
        frag_idx: FragmentIndex::new(1),
        frag_total: 3,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![2; 32],
    };
    assert!(matches!(
        mux.receive_packet(conflict_f1),
        Err(ChannelError::FragmentConflict { .. })
    ));

    for idx in 1u16..3 {
        let f = WirePacket {
            channel_id: ch,
            seq: MessageSeq::new(0),
            frag_idx: FragmentIndex::new(idx),
            frag_total: 4,
            ack_base: MessageSeq::new(0),
            sack_bitmap: 0,
            payload: vec![3; 32],
        };
        assert!(mux.receive_packet(f).is_ok());
    }
    // Now 96 bytes buffered; adding 10 bytes pushes total to 106 > max_payload_bytes (100).
    let overflow_f3 = WirePacket {
        channel_id: ch,
        seq: MessageSeq::new(0),
        frag_idx: FragmentIndex::new(3),
        frag_total: 4,
        ack_base: MessageSeq::new(0),
        sack_bitmap: 0,
        payload: vec![4; 10],
    };
    assert!(matches!(
        mux.receive_packet(overflow_f3),
        Err(ChannelError::PayloadExceedsLimitOnReassembly { .. })
    ));

    // 7. Channel capacity bound (max_channels = 2)
    assert!(mux.open_channel(ChannelId::new(1)).is_ok());
    assert!(matches!(
        mux.open_channel(ChannelId::new(2)),
        Err(ChannelError::ChannelCapacityExceeded {
            max_channels: 2,
            ..
        })
    ));

    let stats = mux.channel_stats(ch).unwrap();
    assert_eq!(stats.dropped_malformed, 6);
    assert_eq!(stats.dropped_out_of_window, 2);
}

#[test]
fn domain_separated_state_hash_replay_determinism_and_pie_zero_residual() {
    assert_eq!(
        RELIABLE_ORDERED_CHANNEL_HASH_DOMAIN,
        b"unbound.net.reliable_ordered_channel.v1"
    );

    let config = ChannelConfig {
        mtu_fragment_bytes: 24,
        rto_ticks: 3,
        max_retransmits: 4,
        ..ChannelConfig::default()
    };

    let run_script = || -> ([u8; 32], [u8; 32], ReliableOrderedChannelMux) {
        let mut a = ReliableOrderedChannelMux::new(config).unwrap();
        let mut b = ReliableOrderedChannelMux::new(config).unwrap();
        let initial_hash = a.state_hash();

        a.capture_pie_snapshot();

        let p0 = a
            .send_message(ChannelId::new(0), &make_payload(0, 0, 60), 0)
            .unwrap();
        let p1 = a
            .send_message(ChannelId::new(2), &make_payload(2, 0, 30), 1)
            .unwrap();

        // Deliver partial fragments to B and send reply from B back to A (piggybacked ACK/SACK).
        b.receive_packet(p0[2].clone()).unwrap();
        b.receive_packet(p1[0].clone()).unwrap();
        b.receive_packet(p1[1].clone()).unwrap();
        let reply = b
            .send_message(ChannelId::new(2), b"ack-piggyback", 2)
            .unwrap();
        a.receive_packet(reply[0].clone()).unwrap();
        let _ = a.poll_retransmits(4);

        let mid_hash = a.state_hash();
        assert_ne!(mid_hash, initial_hash);
        (initial_hash, mid_hash, a)
    };

    let (init1, mid1, mut mux1) = run_script();
    let (init2, mid2, mut mux2) = run_script();

    // Bit-for-bit replay determinism across independent runs.
    assert_eq!(init1, init2);
    assert_eq!(mid1, mid2);

    // PIE zero-residual reset via PieParticipant::reset_pie_state.
    mux1.reset_pie_state();
    assert_eq!(mux1.state_hash(), init1);
    assert_eq!(mux1.channel_count(), 0);
    assert!(mux1.pending_events().is_empty());

    // Sequence numbers reset cleanly back to 0 after PIE reset.
    let post_reset_pkts = mux1.send_message(ChannelId::new(0), b"fresh", 0).unwrap();
    assert_eq!(post_reset_pkts[0].seq, MessageSeq::new(0));

    // PIE snapshot restore via PieParticipant::restore_pie_snapshot.
    mux2.restore_pie_snapshot();
    assert_eq!(mux2.state_hash(), init2);
    assert_eq!(mux2.channel_count(), 0);
}
