use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    AckFeedback, CLIENT_INPUT_REDUNDANCY_DECODER_HASH_DOMAIN,
    CLIENT_INPUT_REDUNDANCY_ENCODER_HASH_DOMAIN, ClientInputFrame, ClientInputRedundancyDecoder,
    ClientInputRedundancyEncoder, RedundancyCodecError, RedundancyConfig,
};

fn make_frame(tick: u32, payload: &[u8]) -> ClientInputFrame {
    ClientInputFrame {
        tick,
        buttons_mask: (tick.wrapping_mul(31)) ^ 0x55AA_1234,
        move_x_q15: ((tick as i32 * 137) % 32_767 - 16_000) as i16,
        move_y_q15: (16_000 - (tick as i32 * 97) % 32_767) as i16,
        payload: payload.to_vec(),
    }
}

#[test]
fn roundtrip_preserves_every_bit_for_multi_frame_window() {
    let config = RedundancyConfig {
        max_window_frames: 16,
        max_redundancy_per_packet: 8,
        max_payload_bytes: 64,
        max_packet_bytes: 512,
    };
    let mut encoder = ClientInputRedundancyEncoder::new(config);
    let mut decoder = ClientInputRedundancyDecoder::new(config);

    let frames = vec![
        ClientInputFrame {
            tick: 0,
            buttons_mask: 0,
            move_x_q15: i16::MIN,
            move_y_q15: i16::MAX,
            payload: Vec::new(),
        },
        ClientInputFrame {
            tick: 1,
            buttons_mask: u32::MAX,
            move_x_q15: -1,
            move_y_q15: 0,
            payload: vec![0x00, 0x7F, 0x80, 0xFF],
        },
        make_frame(2, &[1, 2, 3, 4, 5, 6, 7, 8]),
        make_frame(3, &[0xDE, 0xAD, 0xBE, 0xEF]),
    ];

    for frame in &frames {
        encoder.push_frame(frame.clone()).expect("push valid frame");
    }

    let packet = encoder.encode_packet().expect("encode valid packet");
    let outcome = decoder.decode_packet(&packet).expect("decode valid packet");

    assert_eq!(outcome.recovered_frames, frames);
    assert_eq!(outcome.duplicate_count, 0);
    assert_eq!(outcome.dropped_too_old, 0);
    assert_eq!(
        outcome.ack_feedback,
        AckFeedback {
            highest_ack_tick: 3,
            ack_bitmap: 0b1111,
        }
    );
}

#[test]
fn packet_loss_and_out_of_order_recovery_zero_loss() {
    let config = RedundancyConfig {
        max_window_frames: 32,
        max_redundancy_per_packet: 8,
        max_payload_bytes: 32,
        max_packet_bytes: 1_024,
    };
    let mut encoder = ClientInputRedundancyEncoder::new(config);
    let mut decoder = ClientInputRedundancyDecoder::new(config);

    let mut expected = Vec::new();
    let mut packets = Vec::new();

    for tick in 10..20 {
        let frame = make_frame(tick, &[(tick & 0xFF) as u8, 0x42]);
        expected.push(frame.clone());
        encoder.push_frame(frame).expect("push frame");
        packets.push(encoder.encode_packet().expect("encode packet"));
    }

    let mut received = Vec::new();

    let out_a = decoder.decode_packet(&packets[3]).expect("decode pkt 3");
    assert_eq!(
        out_a
            .recovered_frames
            .iter()
            .map(|f| f.tick)
            .collect::<Vec<_>>(),
        vec![10, 11, 12, 13]
    );
    received.extend(out_a.recovered_frames);

    let out_b = decoder.decode_packet(&packets[9]).expect("decode pkt 9");
    assert_eq!(
        out_b
            .recovered_frames
            .iter()
            .map(|f| f.tick)
            .collect::<Vec<_>>(),
        vec![14, 15, 16, 17, 18, 19]
    );
    assert_eq!(out_b.duplicate_count, 2);
    assert_eq!(out_b.dropped_too_old, 0);
    received.extend(out_b.recovered_frames);

    let out_dup = decoder
        .decode_packet(&packets[6])
        .expect("decode old pkt 6");
    assert!(out_dup.recovered_frames.is_empty());
    assert_eq!(out_dup.duplicate_count, 7);
    assert_eq!(out_dup.dropped_too_old, 0);

    assert_eq!(received, expected);
    assert_eq!(decoder.ack_feedback().highest_ack_tick, 19);
    assert_eq!(decoder.ack_feedback().ack_bitmap, (1_u64 << 10) - 1);
}

#[test]
fn ack_bitmap_prunes_only_confirmed_frames_and_keeps_holes() {
    let config = RedundancyConfig {
        max_window_frames: 16,
        max_redundancy_per_packet: 16,
        max_payload_bytes: 16,
        max_packet_bytes: 1_024,
    };
    let mut encoder = ClientInputRedundancyEncoder::new(config);
    for tick in 100..=105 {
        encoder
            .push_frame(make_frame(tick, &[tick as u8]))
            .expect("push frame");
    }

    let ack_with_holes = AckFeedback {
        highest_ack_tick: 105,
        ack_bitmap: (1_u64 << 0) | (1_u64 << 2) | (1_u64 << 4),
    };
    let pruned = encoder.apply_ack(ack_with_holes);
    assert_eq!(pruned, 3);
    assert_eq!(encoder.pending_ticks(), vec![100, 102, 104]);

    let mut decoder = ClientInputRedundancyDecoder::new(config);
    let packet = encoder.encode_packet().expect("encode hole frames");
    let outcome = decoder.decode_packet(&packet).expect("decode hole frames");
    assert_eq!(
        outcome
            .recovered_frames
            .iter()
            .map(|f| f.tick)
            .collect::<Vec<_>>(),
        vec![100, 102, 104]
    );
    assert_eq!(
        outcome.ack_feedback,
        AckFeedback {
            highest_ack_tick: 104,
            ack_bitmap: (1_u64 << 0) | (1_u64 << 2) | (1_u64 << 4),
        }
    );

    let pruned_rest = encoder.apply_ack(outcome.ack_feedback);
    assert_eq!(pruned_rest, 3);
    assert_eq!(encoder.pending_frame_count(), 0);
}

#[test]
fn decoder_drops_frames_older_than_window_without_duplication() {
    let config = RedundancyConfig {
        max_window_frames: 4,
        max_redundancy_per_packet: 4,
        max_payload_bytes: 16,
        max_packet_bytes: 256,
    };
    let mut enc_old = ClientInputRedundancyEncoder::new(config);
    enc_old
        .push_frame(make_frame(1, b"a"))
        .expect("push tick 1");
    enc_old
        .push_frame(make_frame(2, b"b"))
        .expect("push tick 2");
    let pkt_old = enc_old.encode_packet().expect("encode old");

    let mut enc_new = ClientInputRedundancyEncoder::new(config);
    for tick in 7..=10 {
        enc_new
            .push_frame(make_frame(tick, b"n"))
            .expect("push new");
    }
    let pkt_new = enc_new.encode_packet().expect("encode new");

    let mut decoder = ClientInputRedundancyDecoder::new(config);
    let out_new = decoder.decode_packet(&pkt_new).expect("decode new");
    assert_eq!(
        out_new
            .recovered_frames
            .iter()
            .map(|f| f.tick)
            .collect::<Vec<_>>(),
        vec![7, 8, 9, 10]
    );
    assert_eq!(out_new.ack_feedback.highest_ack_tick, 10);
    assert_eq!(out_new.ack_feedback.ack_bitmap, 0b1111);

    let out_old = decoder.decode_packet(&pkt_old).expect("decode old");
    assert!(out_old.recovered_frames.is_empty());
    assert_eq!(out_old.duplicate_count, 0);
    assert_eq!(out_old.dropped_too_old, 2);
}

#[test]
fn encoder_respects_packet_byte_budget_and_window_eviction() {
    let config = RedundancyConfig {
        max_window_frames: 8,
        max_redundancy_per_packet: 8,
        max_payload_bytes: 20,
        max_packet_bytes: 8 + 2 * (14 + 10),
    };
    let mut encoder = ClientInputRedundancyEncoder::new(config);
    for tick in 1..=12 {
        encoder
            .push_frame(make_frame(tick, &[tick as u8; 10]))
            .expect("push frame");
    }
    assert_eq!(encoder.pending_ticks(), vec![5, 6, 7, 8, 9, 10, 11, 12]);

    let packet = encoder.encode_packet().expect("encode capped packet");
    assert!(packet.len() <= config.max_packet_bytes);

    let mut decoder = ClientInputRedundancyDecoder::new(config);
    let outcome = decoder
        .decode_packet(&packet)
        .expect("decode capped packet");
    assert_eq!(
        outcome
            .recovered_frames
            .iter()
            .map(|f| f.tick)
            .collect::<Vec<_>>(),
        vec![11, 12]
    );
}

#[test]
fn malformed_truncated_oversized_and_overflow_packets_return_errors_without_mutating_state() {
    let config = RedundancyConfig {
        max_window_frames: 16,
        max_redundancy_per_packet: 4,
        max_payload_bytes: 8,
        max_packet_bytes: 128,
    };
    let mut encoder = ClientInputRedundancyEncoder::new(config);
    let mut decoder = ClientInputRedundancyDecoder::new(config);

    assert_eq!(
        encoder.push_frame(make_frame(1, &[0_u8; 9])),
        Err(RedundancyCodecError::PayloadTooLarge)
    );
    assert_eq!(
        encoder.push_frame(make_frame(u32::MAX, b"ok")),
        Err(RedundancyCodecError::TickOverflow)
    );

    let initial_hash = decoder.state_hash();

    assert_eq!(
        decoder.decode_packet(&[]),
        Err(RedundancyCodecError::PacketTruncated)
    );
    assert_eq!(
        decoder.decode_packet(&[0x55, 0x49, 0x52]),
        Err(RedundancyCodecError::PacketTruncated)
    );

    let bad_magic = [b'B', b'A', b'D', b'!', 1, 0, 1, 0];
    assert_eq!(
        decoder.decode_packet(&bad_magic),
        Err(RedundancyCodecError::PacketTruncated)
    );

    let zero_frames = [b'U', b'I', b'R', b'C', 1, 0, 0, 0];
    assert_eq!(
        decoder.decode_packet(&zero_frames),
        Err(RedundancyCodecError::InvalidFrameCount)
    );

    let too_many_frames = [b'U', b'I', b'R', b'C', 1, 0, 5, 0];
    assert_eq!(
        decoder.decode_packet(&too_many_frames),
        Err(RedundancyCodecError::InvalidFrameCount)
    );

    let oom_claim_frames = [b'U', b'I', b'R', b'C', 1, 0, 0xFF, 0xFF];
    assert_eq!(
        decoder.decode_packet(&oom_claim_frames),
        Err(RedundancyCodecError::InvalidFrameCount)
    );

    let oversized_packet = vec![0_u8; 129];
    assert_eq!(
        decoder.decode_packet(&oversized_packet),
        Err(RedundancyCodecError::PacketTooLarge)
    );

    let mut payload_overflow = Vec::new();
    payload_overflow.extend_from_slice(b"UIRC");
    payload_overflow.push(1);
    payload_overflow.push(0);
    payload_overflow.extend_from_slice(&1_u16.to_le_bytes());
    payload_overflow.extend_from_slice(&5_u32.to_le_bytes());
    payload_overflow.extend_from_slice(&0_u32.to_le_bytes());
    payload_overflow.extend_from_slice(&0_i16.to_le_bytes());
    payload_overflow.extend_from_slice(&0_i16.to_le_bytes());
    payload_overflow.extend_from_slice(&9_u16.to_le_bytes());
    payload_overflow.extend_from_slice(&[0_u8; 9]);
    assert_eq!(
        decoder.decode_packet(&payload_overflow),
        Err(RedundancyCodecError::PayloadTooLarge)
    );

    let mut truncated_payload = Vec::new();
    truncated_payload.extend_from_slice(b"UIRC");
    truncated_payload.push(1);
    truncated_payload.push(0);
    truncated_payload.extend_from_slice(&1_u16.to_le_bytes());
    truncated_payload.extend_from_slice(&5_u32.to_le_bytes());
    truncated_payload.extend_from_slice(&0_u32.to_le_bytes());
    truncated_payload.extend_from_slice(&0_i16.to_le_bytes());
    truncated_payload.extend_from_slice(&0_i16.to_le_bytes());
    truncated_payload.extend_from_slice(&6_u16.to_le_bytes());
    truncated_payload.extend_from_slice(&[1, 2, 3]);
    assert_eq!(
        decoder.decode_packet(&truncated_payload),
        Err(RedundancyCodecError::PacketTruncated)
    );

    let mut tick_overflow_packet = Vec::new();
    tick_overflow_packet.extend_from_slice(b"UIRC");
    tick_overflow_packet.push(1);
    tick_overflow_packet.push(0);
    tick_overflow_packet.extend_from_slice(&1_u16.to_le_bytes());
    tick_overflow_packet.extend_from_slice(&u32::MAX.to_le_bytes());
    tick_overflow_packet.extend_from_slice(&0_u32.to_le_bytes());
    tick_overflow_packet.extend_from_slice(&0_i16.to_le_bytes());
    tick_overflow_packet.extend_from_slice(&0_i16.to_le_bytes());
    tick_overflow_packet.extend_from_slice(&0_u16.to_le_bytes());
    assert_eq!(
        decoder.decode_packet(&tick_overflow_packet),
        Err(RedundancyCodecError::TickOverflow)
    );

    assert_eq!(decoder.state_hash(), initial_hash);
}

#[test]
fn state_hash_determinism_domain_isolation_and_pie_zero_residue() {
    assert_eq!(
        CLIENT_INPUT_REDUNDANCY_ENCODER_HASH_DOMAIN,
        b"unbound.net.client_input_redundancy_encoder.v1"
    );
    assert_eq!(
        CLIENT_INPUT_REDUNDANCY_DECODER_HASH_DOMAIN,
        b"unbound.net.client_input_redundancy_decoder.v1"
    );

    let config = RedundancyConfig::default();
    let fresh_enc = ClientInputRedundancyEncoder::new(config);
    let fresh_dec = ClientInputRedundancyDecoder::new(config);
    assert_ne!(fresh_enc.state_hash(), fresh_dec.state_hash());

    let mut enc_a = ClientInputRedundancyEncoder::new(config);
    let mut enc_b = ClientInputRedundancyEncoder::new(config);
    let mut dec_a = ClientInputRedundancyDecoder::new(config);
    let mut dec_b = ClientInputRedundancyDecoder::new(config);

    for tick in 50..56 {
        let frame = make_frame(tick, &[tick as u8, 0x99]);
        enc_a.push_frame(frame.clone()).expect("push a");
        enc_b.push_frame(frame).expect("push b");
    }

    let pkt_a = enc_a.encode_packet().expect("encode a");
    let pkt_b = enc_b.encode_packet().expect("encode b");
    assert_eq!(pkt_a, pkt_b);
    assert_eq!(enc_a.state_hash(), enc_b.state_hash());

    let out_a = dec_a.decode_packet(&pkt_a).expect("decode a");
    let out_b = dec_b.decode_packet(&pkt_b).expect("decode b");
    assert_eq!(out_a, out_b);
    assert_eq!(dec_a.state_hash(), dec_b.state_hash());

    enc_a.capture_pie_snapshot();
    dec_a.capture_pie_snapshot();
    let enc_snap_hash = enc_a.state_hash();
    let dec_snap_hash = dec_a.state_hash();

    enc_a.apply_ack(out_a.ack_feedback);
    assert_ne!(enc_a.state_hash(), enc_snap_hash);

    enc_a.reset_for_pie();
    dec_a.reset_for_pie();
    assert_eq!(enc_a.state_hash(), fresh_enc.state_hash());
    assert_eq!(dec_a.state_hash(), fresh_dec.state_hash());
    assert_eq!(enc_a.config(), config);
    assert_eq!(dec_a.config(), config);

    enc_a.restore_pie_snapshot();
    dec_a.restore_pie_snapshot();
    assert_eq!(enc_a.state_hash(), enc_snap_hash);
    assert_eq!(dec_a.state_hash(), dec_snap_hash);
}

#[test]
fn full_64_bit_window_and_near_max_u32_ticks_work_without_overflow() {
    let config = RedundancyConfig {
        max_window_frames: 64,
        max_redundancy_per_packet: 64,
        max_payload_bytes: 8,
        max_packet_bytes: 2_048,
    };
    let mut encoder = ClientInputRedundancyEncoder::new(config);
    let mut decoder = ClientInputRedundancyDecoder::new(config);

    let start_tick = u32::MAX - 64;
    let end_tick = u32::MAX - 1;
    for tick in start_tick..=end_tick {
        encoder
            .push_frame(make_frame(tick, &[(tick & 0xFF) as u8]))
            .expect("push near-max tick");
    }
    assert_eq!(encoder.pending_frame_count(), 64);

    let packet = encoder
        .encode_packet()
        .expect("encode full 64-frame window");
    let outcome = decoder
        .decode_packet(&packet)
        .expect("decode full 64-frame window");

    assert_eq!(outcome.recovered_frames.len(), 64);
    assert_eq!(outcome.recovered_frames[0].tick, start_tick);
    assert_eq!(outcome.recovered_frames[63].tick, end_tick);
    assert_eq!(outcome.ack_feedback.highest_ack_tick, end_tick);
    assert_eq!(outcome.ack_feedback.ack_bitmap, u64::MAX);

    let pruned = encoder.apply_ack(outcome.ack_feedback);
    assert_eq!(pruned, 64);
    assert_eq!(encoder.pending_frame_count(), 0);
}

#[test]
fn weak_network_200_tick_simulation_recovers_all_frames_deterministically() {
    let config = RedundancyConfig {
        max_window_frames: 64,
        max_redundancy_per_packet: 12,
        max_payload_bytes: 16,
        max_packet_bytes: 1_200,
    };
    let mut encoder = ClientInputRedundancyEncoder::new(config);
    let mut decoder = ClientInputRedundancyDecoder::new(config);

    let mut expected_frames = Vec::new();
    let mut recovered_map = std::collections::BTreeMap::new();
    let mut delayed_acks: std::collections::VecDeque<AckFeedback> =
        std::collections::VecDeque::new();
    let mut pending_packets: Vec<Vec<u8>> = Vec::new();

    for tick in 0..200_u32 {
        let frame = make_frame(tick, &[(tick & 0xFF) as u8, ((tick >> 4) & 0xFF) as u8]);
        expected_frames.push(frame.clone());
        encoder.push_frame(frame).expect("push sim frame");

        let packet = encoder.encode_packet().expect("encode sim packet");
        let drop_pattern = (tick.wrapping_mul(73) ^ (tick >> 2)) % 10;
        if drop_pattern >= 4 {
            pending_packets.push(packet);
        }

        if pending_packets.len() >= 3 || tick == 199 {
            pending_packets.reverse();
            for pkt in pending_packets.drain(..) {
                let outcome = decoder.decode_packet(&pkt).expect("decode sim packet");
                for recovered in outcome.recovered_frames {
                    let prev = recovered_map.insert(recovered.tick, recovered);
                    assert!(prev.is_none());
                }
                delayed_acks.push_back(outcome.ack_feedback);
            }
        }

        if delayed_acks.len() >= 2
            && let Some(ack) = delayed_acks.pop_front()
        {
            encoder.apply_ack(ack);
        }
    }

    let final_pkt = encoder.encode_packet().expect("encode final flush");
    let final_out = decoder
        .decode_packet(&final_pkt)
        .expect("decode final flush");
    for recovered in final_out.recovered_frames {
        let prev = recovered_map.insert(recovered.tick, recovered);
        assert!(prev.is_none());
    }
    encoder.apply_ack(final_out.ack_feedback);

    let recovered_vec: Vec<ClientInputFrame> = recovered_map.into_values().collect();
    assert_eq!(recovered_vec, expected_frames);
    assert_eq!(encoder.pending_frame_count(), 0);
}

#[test]
fn decoder_handles_intra_packet_duplicates_unsorted_frames_and_trailing_garbage() {
    let config = RedundancyConfig {
        max_window_frames: 16,
        max_redundancy_per_packet: 8,
        max_payload_bytes: 16,
        max_packet_bytes: 512,
    };
    let mut decoder = ClientInputRedundancyDecoder::new(config);

    let mut packet = Vec::new();
    packet.extend_from_slice(b"UIRC");
    packet.push(1);
    packet.push(0);
    packet.extend_from_slice(&3_u16.to_le_bytes());

    for (tick, payload) in [(12_u32, b"c".as_slice()), (10_u32, b"a"), (12_u32, b"c")] {
        packet.extend_from_slice(&tick.to_le_bytes());
        packet.extend_from_slice(&1_u32.to_le_bytes());
        packet.extend_from_slice(&100_i16.to_le_bytes());
        packet.extend_from_slice(&(-100_i16).to_le_bytes());
        packet.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        packet.extend_from_slice(payload);
    }

    let mut with_trailing = packet.clone();
    with_trailing.push(0xFF);
    assert_eq!(
        decoder.decode_packet(&with_trailing),
        Err(RedundancyCodecError::PacketTruncated)
    );

    let outcome = decoder
        .decode_packet(&packet)
        .expect("decode unsorted with intra-packet dup");
    assert_eq!(
        outcome
            .recovered_frames
            .iter()
            .map(|f| f.tick)
            .collect::<Vec<_>>(),
        vec![10, 12]
    );
    assert_eq!(outcome.duplicate_count, 1);
    assert_eq!(outcome.dropped_too_old, 0);
    assert_eq!(
        outcome.ack_feedback,
        AckFeedback {
            highest_ack_tick: 12,
            ack_bitmap: (1_u64 << 0) | (1_u64 << 2),
        }
    );
}
