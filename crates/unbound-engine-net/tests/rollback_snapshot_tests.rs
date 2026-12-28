use unbound_engine_core::blake3_hash;
use unbound_engine_net::{
    CompressedRollbackSnapshotRing, MAX_ROLLBACK_SNAPSHOT_BYTES, MAX_ROLLBACK_SNAPSHOT_CAPACITY,
    PPM_SCALE, RollbackSnapshotConfig, RollbackSnapshotError, SnapshotFrameKind,
    decode_keyframe_rle, decode_xor_delta_rle, encode_keyframe_rle, encode_xor_delta_rle,
};

fn build_world_state(seed: u64, size: usize) -> Vec<u8> {
    let mut state = vec![0_u8; size];
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    for chunk in state.chunks_mut(32) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let active_len = chunk.len().min(4);
        chunk[..active_len].copy_from_slice(&x.to_le_bytes()[..active_len]);
    }
    state
}

fn mutate_world_state(state: &mut [u8], tick: u64) {
    if state.is_empty() {
        return;
    }
    let idx_a = ((tick.wrapping_mul(17)) as usize) % state.len();
    let idx_b = ((tick.wrapping_mul(53) + 11) as usize) % state.len();
    state[idx_a] = state[idx_a].wrapping_add((tick as u8) ^ 0x5A);
    state[idx_b] ^= ((tick >> 1) as u8).wrapping_add(0x13);
}

#[test]
fn ring_overwrite_boundaries_preserve_all_surviving_frames() {
    let cfg = RollbackSnapshotConfig::new(5, 4, 16 * 1024);
    let mut ring = CompressedRollbackSnapshotRing::new(cfg).expect("valid config");

    let mut state = build_world_state(101, 2048);
    let mut history: Vec<(u64, Vec<u8>)> = Vec::new();

    for tick in 10..=26_u64 {
        mutate_world_state(&mut state, tick);
        if tick == 18 {
            state.extend_from_slice(&[0x7E; 128]);
        }
        if tick == 22 {
            state.truncate(1536);
        }
        let meta = ring.push_snapshot(tick, &state).expect("push snapshot");
        assert_eq!(meta.tick, tick);
        assert_eq!(meta.raw_bytes, state.len());
        assert_eq!(meta.payload_hash, blake3_hash(&state));
        history.push((tick, state.clone()));
    }

    assert_eq!(ring.len(), 5);
    assert_eq!(ring.oldest_tick(), Some(22));
    assert_eq!(ring.latest_tick(), Some(26));
    assert!(!ring.contains_tick(21));

    let (oldest_meta, oldest_bytes) = ring
        .restore_oldest()
        .expect("restore oldest")
        .expect("non-empty oldest");
    assert_eq!(oldest_meta.tick, 22);
    assert_eq!(oldest_bytes, history[12].1);

    let (latest_meta, latest_bytes) = ring
        .restore_latest()
        .expect("restore latest")
        .expect("non-empty latest");
    assert_eq!(latest_meta.tick, 26);
    assert_eq!(latest_bytes, history[16].1);

    for (tick, expected) in history.iter().skip(12) {
        assert!(ring.contains_tick(*tick));
        let restored = ring.restore_snapshot(*tick).expect("restore tick");
        assert_eq!(&restored, expected);
    }

    let metrics = ring.metrics();
    assert_eq!(metrics.stored_frames, 5);
    assert_eq!(metrics.total_pushed, 17);
    assert_eq!(metrics.evicted_count, 12);
    assert!(metrics.keyframe_count >= 1);
    assert_eq!(
        metrics.keyframe_count + metrics.delta_frame_count,
        metrics.stored_frames
    );
}

#[test]
fn single_slot_ring_overwrites_cleanly() {
    let cfg = RollbackSnapshotConfig::new(1, 1, 1024);
    let mut ring = CompressedRollbackSnapshotRing::new(cfg).expect("valid config");

    ring.push_snapshot(1, b"frame-1").expect("push 1");
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.restore_snapshot(1).expect("restore 1"), b"frame-1");

    ring.push_snapshot(2, b"frame-2-longer").expect("push 2");
    assert_eq!(ring.len(), 1);
    assert!(!ring.contains_tick(1));
    assert_eq!(
        ring.restore_snapshot(2).expect("restore 2"),
        b"frame-2-longer"
    );
    assert_eq!(ring.metrics().evicted_count, 1);
}

#[test]
fn keyframe_and_delta_codec_roundtrip_and_compression_metrics() {
    let cfg = RollbackSnapshotConfig::new(16, 8, 64 * 1024);
    let mut ring = CompressedRollbackSnapshotRing::new(cfg).expect("valid config");

    let mut state = vec![0_u8; 4096];
    for i in 0..64 {
        state[i * 64] = (i as u8).wrapping_mul(3).wrapping_add(1);
    }

    let mut snapshots = Vec::new();
    for tick in 0..12_u64 {
        mutate_world_state(&mut state, tick + 1);
        let meta = ring.push_snapshot(tick, &state).expect("push");
        snapshots.push((tick, state.clone(), meta));
    }

    assert_eq!(snapshots[0].2.kind, SnapshotFrameKind::Keyframe);
    assert_eq!(snapshots[0].2.base_tick, None);
    assert!(snapshots[1..8].iter().any(
        |(_, _, meta)| meta.kind == SnapshotFrameKind::DeltaFrame && meta.base_tick == Some(0)
    ));
    assert_eq!(snapshots[8].2.kind, SnapshotFrameKind::Keyframe);

    for (tick, expected, meta) in &snapshots {
        let restored = ring.restore_snapshot(*tick).expect("restore");
        assert_eq!(&restored, expected);
        assert_eq!(blake3_hash(&restored), meta.payload_hash);
    }

    let metrics = ring.metrics();
    assert!(metrics.compressed_bytes_total < metrics.raw_bytes_total / 4);
    assert!(metrics.compression_ratio_ppm < PPM_SCALE / 4);
    assert_eq!(
        metrics.saved_bytes,
        metrics.raw_bytes_total - metrics.compressed_bytes_total
    );
    assert!(metrics.estimated_heap_bytes >= metrics.compressed_bytes_total);

    let raw_empty: &[u8] = &[];
    let enc_empty = encode_keyframe_rle(raw_empty).expect("encode empty");
    assert_eq!(
        decode_keyframe_rle(&enc_empty, 1024).expect("decode empty"),
        raw_empty
    );

    let delta_empty = encode_xor_delta_rle(&state, raw_empty).expect("encode empty delta");
    assert_eq!(
        decode_xor_delta_rle(&state, &delta_empty, 4096).expect("decode empty delta"),
        raw_empty
    );

    assert!(matches!(
        decode_keyframe_rle(&[1, 2], 1024),
        Err(RollbackSnapshotError::CorruptedEncoding { .. })
    ));
    let mut truncated_stream = encode_keyframe_rle(&[1, 2, 3, 4, 5, 6]).expect("encode");
    truncated_stream.pop();
    assert!(matches!(
        decode_keyframe_rle(&truncated_stream, 1024),
        Err(RollbackSnapshotError::CorruptedEncoding { .. })
    ));
}

#[test]
fn rejects_invalid_config_duplicate_out_of_order_and_oversized_inputs() {
    assert!(matches!(
        CompressedRollbackSnapshotRing::new(RollbackSnapshotConfig::new(0, 1, 1024)),
        Err(RollbackSnapshotError::InvalidConfig {
            field: "capacity",
            ..
        })
    ));
    assert!(matches!(
        CompressedRollbackSnapshotRing::new(RollbackSnapshotConfig::new(
            MAX_ROLLBACK_SNAPSHOT_CAPACITY + 1,
            1,
            1024
        )),
        Err(RollbackSnapshotError::InvalidConfig {
            field: "capacity",
            ..
        })
    ));
    assert!(matches!(
        CompressedRollbackSnapshotRing::new(RollbackSnapshotConfig::new(4, 0, 1024)),
        Err(RollbackSnapshotError::InvalidConfig {
            field: "keyframe_interval",
            ..
        })
    ));
    assert!(matches!(
        CompressedRollbackSnapshotRing::new(RollbackSnapshotConfig::new(4, 5, 1024)),
        Err(RollbackSnapshotError::InvalidConfig {
            field: "keyframe_interval",
            ..
        })
    ));
    assert!(matches!(
        CompressedRollbackSnapshotRing::new(RollbackSnapshotConfig::new(4, 2, 0)),
        Err(RollbackSnapshotError::InvalidConfig {
            field: "max_snapshot_bytes",
            ..
        })
    ));
    assert!(matches!(
        CompressedRollbackSnapshotRing::new(RollbackSnapshotConfig::new(
            4,
            2,
            MAX_ROLLBACK_SNAPSHOT_BYTES + 1
        )),
        Err(RollbackSnapshotError::InvalidConfig {
            field: "max_snapshot_bytes",
            ..
        })
    ));

    let cfg = RollbackSnapshotConfig::new(8, 4, 64);
    let mut ring = CompressedRollbackSnapshotRing::new(cfg).expect("valid config");

    assert!(matches!(
        ring.push_snapshot(1, &[0_u8; 65]),
        Err(RollbackSnapshotError::SnapshotTooLarge { len: 65, max: 64 })
    ));
    assert!(ring.is_empty());

    ring.push_snapshot(10, &[1, 2, 3, 4]).expect("push 10");
    assert!(matches!(
        ring.push_snapshot(10, &[1, 2, 3, 4]),
        Err(RollbackSnapshotError::DuplicateTick { tick: 10 })
    ));
    assert!(matches!(
        ring.push_snapshot(9, &[1, 2, 3, 4]),
        Err(RollbackSnapshotError::OutOfOrderTick {
            tick: 9,
            latest_tick: 10
        })
    ));
    assert!(matches!(
        ring.restore_snapshot(99),
        Err(RollbackSnapshotError::SnapshotNotFound { tick: 99 })
    ));
    assert!(matches!(
        ring.rollback_to(99),
        Err(RollbackSnapshotError::SnapshotNotFound { tick: 99 })
    ));
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.latest_tick(), Some(10));
}

#[test]
fn truncate_confirmed_and_rollback_prune_future_and_allow_new_branch() {
    let cfg = RollbackSnapshotConfig::new(16, 6, 8192);
    let mut ring = CompressedRollbackSnapshotRing::new(cfg).expect("valid config");

    let mut state = build_world_state(77, 1024);
    let mut branch_a = Vec::new();
    for tick in 1..=10_u64 {
        mutate_world_state(&mut state, tick);
        ring.push_snapshot(tick, &state).expect("push branch A");
        branch_a.push((tick, state.clone()));
    }

    let truncated = ring.truncate_confirmed(4).expect("truncate < 4");
    assert_eq!(truncated, 3);
    assert_eq!(ring.oldest_tick(), Some(4));
    assert!(!ring.contains_tick(3));
    for (tick, expected) in branch_a.iter().skip(3) {
        assert_eq!(ring.restore_snapshot(*tick).expect("restore"), *expected);
    }

    let rollback = ring.rollback_to(6).expect("rollback to 6");
    assert_eq!(rollback.meta.tick, 6);
    assert_eq!(rollback.payload, branch_a[5].1);
    assert_eq!(rollback.discarded_frames, 4);
    assert_eq!(ring.latest_tick(), Some(6));
    assert!(!ring.contains_tick(7));
    assert!(!ring.contains_tick(10));

    let mut branch_b_state = rollback.payload;
    let mut branch_b = Vec::new();
    for tick in 7..=10_u64 {
        branch_b_state[0] = branch_b_state[0].wrapping_add(0x31);
        mutate_world_state(&mut branch_b_state, tick + 1000);
        ring.push_snapshot(tick, &branch_b_state)
            .expect("push branch B");
        branch_b.push((tick, branch_b_state.clone()));
    }

    for (tick, expected) in &branch_b {
        let restored = ring.restore_snapshot(*tick).expect("restore branch B");
        assert_eq!(&restored, expected);
        assert_ne!(restored, branch_a[(*tick as usize) - 1].1);
    }

    let metrics = ring.metrics();
    assert_eq!(metrics.truncated_count, 3);
    assert_eq!(metrics.rollback_count, 1);
    assert_eq!(metrics.discarded_by_rollback, 4);

    let cleared = ring.truncate_confirmed(100).expect("truncate all");
    assert_eq!(cleared, 7);
    assert!(ring.is_empty());
    assert_eq!(ring.oldest_tick(), None);
    assert_eq!(ring.latest_tick(), None);
}

#[test]
fn dual_run_determinism_and_pie_reset_isolation() {
    let cfg = RollbackSnapshotConfig::new(8, 4, 8192);
    let mut ring_a = CompressedRollbackSnapshotRing::new(cfg).expect("ring A");
    let mut ring_b = CompressedRollbackSnapshotRing::new(cfg).expect("ring B");

    let initial_digest = ring_a.deterministic_digest();
    assert_eq!(initial_digest, ring_b.deterministic_digest());

    let run_workload = |ring: &mut CompressedRollbackSnapshotRing| -> Vec<[u8; 32]> {
        let mut digests = Vec::new();
        let mut state = build_world_state(4242, 1536);

        for tick in 1..=14_u64 {
            mutate_world_state(&mut state, tick);
            ring.push_snapshot(tick, &state).expect("push");
            digests.push(ring.deterministic_digest());
        }
        ring.truncate_confirmed(9).expect("truncate");
        digests.push(ring.deterministic_digest());

        let restored = ring.rollback_to(11).expect("rollback");
        digests.push(ring.deterministic_digest());

        let mut diverged = restored.payload;
        for tick in 12..=18_u64 {
            mutate_world_state(&mut diverged, tick + 500);
            ring.push_snapshot(tick, &diverged).expect("push diverged");
            digests.push(ring.deterministic_digest());
        }
        digests
    };

    let digests_a = run_workload(&mut ring_a);
    let digests_b = run_workload(&mut ring_b);
    assert_eq!(digests_a, digests_b);
    assert_eq!(ring_a.metrics(), ring_b.metrics());

    ring_a.reset();
    assert!(ring_a.is_empty());
    assert_eq!(ring_a.oldest_tick(), None);
    assert_eq!(ring_a.latest_tick(), None);
    assert_eq!(ring_a.deterministic_digest(), initial_digest);

    let fresh = CompressedRollbackSnapshotRing::new(cfg).expect("fresh");
    assert_eq!(ring_a.metrics(), fresh.metrics());

    let digests_after_reset = run_workload(&mut ring_a);
    assert_eq!(digests_after_reset, digests_b);
    assert_eq!(ring_a.metrics(), ring_b.metrics());
}
