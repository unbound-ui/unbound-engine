use unbound_engine_core::PieParticipant;
use unbound_engine_persist::world_chunk_wal::{
    ChunkCoord, WAL_FORMAT_VERSION, WAL_GENESIS_HASH, WAL_MIN_RECORD_LEN, WAL_RECORD_HEADER_LEN,
    WAL_RECORD_MAGIC, WORLD_CHUNK_WAL_DOMAIN, WalConfig, WalCorruptionKind, WalError, WalLsn,
    WalOp, WorldChunkWal,
};

#[test]
fn append_and_clean_replay_roundtrip() {
    let mut wal = WorldChunkWal::new(WalConfig::default()).expect("valid default config");
    let c0 = ChunkCoord::new(0, 0, 0);
    let c1 = ChunkCoord::new(-3, 2, 7);

    let lsn1 = wal
        .append_op(WalOp::PutChunkPatch {
            coord: c0,
            bytes: vec![1, 2, 3, 4],
        })
        .expect("append put c0");
    let lsn2 = wal
        .append_op(WalOp::PutChunkPatch {
            coord: c1,
            bytes: vec![9, 8, 7],
        })
        .expect("append put c1");
    let lsn3 = wal
        .append_op(WalOp::CheckpointBarrier { snapshot_lsn: lsn2 })
        .expect("append barrier");
    let lsn4 = wal
        .append_op(WalOp::DeleteChunk { coord: c0 })
        .expect("append delete c0");

    assert_eq!(lsn1, WalLsn(1));
    assert_eq!(lsn2, WalLsn(2));
    assert_eq!(lsn3, WalLsn(3));
    assert_eq!(lsn4, WalLsn(4));
    assert_eq!(wal.last_lsn(), WalLsn(4));
    assert_eq!(wal.record_count(), 4);
    assert_eq!(wal.chunk(c0), None);
    assert_eq!(wal.chunk(c1), Some(&[9_u8, 8, 7][..]));

    let raw = wal.raw_bytes().to_vec();
    let mut replayed = WorldChunkWal::new(WalConfig::default()).expect("valid default config");
    let report = replayed.replay_bytes(&raw).expect("clean replay");

    assert!(report.is_clean());
    assert_eq!(report.applied_records, 4);
    assert_eq!(report.valid_bytes_len, raw.len());
    assert_eq!(report.truncated_tail_bytes, 0);
    assert_eq!(report.last_valid_lsn, WalLsn(4));
    assert_eq!(report.last_valid_hash, wal.tail_hash());
    assert_eq!(report.last_checkpoint_lsn, Some(WalLsn(2)));
    assert_eq!(replayed.state_hash(), wal.state_hash());
    assert_eq!(replayed.logical_state_hash(), wal.logical_state_hash());
}

#[test]
fn crash_truncation_every_byte_offset_recovers_deterministically() {
    let mut wal = WorldChunkWal::new(WalConfig::default()).expect("valid config");
    let mut boundary_offsets = Vec::new();
    let mut expected_lsns = Vec::new();
    let mut expected_hashes = Vec::new();

    for i in 0_i32..6 {
        let coord = ChunkCoord::new(i, -i, i * 2);
        let op = if i % 3 == 2 {
            WalOp::DeleteChunk {
                coord: ChunkCoord::new(i - 1, -(i - 1), (i - 1) * 2),
            }
        } else {
            WalOp::PutChunkPatch {
                coord,
                bytes: vec![u8::try_from(i).expect("small i"); 19 + usize::try_from(i).expect("i")],
            }
        };
        let lsn = wal.append_op(op).expect("append op");
        boundary_offsets.push(wal.raw_bytes().len());
        expected_lsns.push(lsn);
        expected_hashes.push(wal.logical_state_hash());
    }

    let full_bytes = wal.raw_bytes().to_vec();

    // Test every single possible byte truncation position from 0 to full_bytes.len().
    for cut in 0..=full_bytes.len() {
        let truncated = &full_bytes[..cut];
        let mut recovery = WorldChunkWal::new(WalConfig::default()).expect("valid config");
        let report = recovery
            .replay_bytes(truncated)
            .expect("auto-truncate should never panic or error");

        let expected_complete_count = boundary_offsets.iter().filter(|&&end| end <= cut).count();
        assert_eq!(report.applied_records, expected_complete_count);

        if expected_complete_count == 0 {
            assert_eq!(report.last_valid_lsn, WalLsn::ZERO);
            assert_eq!(report.valid_bytes_len, 0);
            assert_eq!(report.truncated_tail_bytes, cut);
        } else {
            let expected_end = boundary_offsets[expected_complete_count - 1];
            assert_eq!(
                report.last_valid_lsn,
                expected_lsns[expected_complete_count - 1]
            );
            assert_eq!(report.valid_bytes_len, expected_end);
            assert_eq!(report.truncated_tail_bytes, cut - expected_end);
            assert_eq!(
                report.logical_state_hash,
                expected_hashes[expected_complete_count - 1]
            );
        }

        if report.truncated_tail_bytes == 0 {
            assert!(report.is_clean());
        } else {
            let info = report.corruption.expect("corruption info present");
            assert_eq!(info.truncated_bytes, report.truncated_tail_bytes);
            assert!(matches!(
                info.kind,
                WalCorruptionKind::TruncatedHeader | WalCorruptionKind::TruncatedPayloadOrTrailer
            ));
        }
    }
}

#[test]
fn mid_stream_tampering_truncates_corrupted_record_and_all_followers() {
    let mut wal = WorldChunkWal::new(WalConfig::default()).expect("valid config");
    let mut offsets = Vec::new();
    for i in 0_i32..5 {
        wal.append_op(WalOp::PutChunkPatch {
            coord: ChunkCoord::new(i, 0, 0),
            bytes: vec![0xA0 + u8::try_from(i).expect("small"); 32],
        })
        .expect("append");
        offsets.push(wal.raw_bytes().len());
    }

    // Flip a byte inside record #3's payload (0-based index 2, LSN 3).
    let mut tampered = wal.raw_bytes().to_vec();
    let record2_start = offsets[1];
    let flip_idx = record2_start + WAL_RECORD_HEADER_LEN + 5;
    tampered[flip_idx] ^= 0xFF;

    // Auto-truncate mode recovers records 1..=2 and drops records 3..=5.
    let mut recovery = WorldChunkWal::new(WalConfig::default()).expect("valid config");
    let report = recovery
        .replay_bytes(&tampered)
        .expect("auto-truncate recovery");

    assert_eq!(report.applied_records, 2);
    assert_eq!(report.last_valid_lsn, WalLsn(2));
    assert_eq!(report.valid_bytes_len, record2_start);
    assert_eq!(report.truncated_tail_bytes, tampered.len() - record2_start);
    let info = report.corruption.expect("mid-stream corruption reported");
    assert_eq!(info.offset, record2_start);
    assert_eq!(info.record_index, 2);
    assert_eq!(info.kind, WalCorruptionKind::HashMismatch);
    assert!(info.is_mid_stream);
    assert_eq!(recovery.chunks().len(), 2);
    assert!(recovery.chunk(ChunkCoord::new(2, 0, 0)).is_none());

    // Strict mode returns HashMismatch error without mutating state.
    let strict_cfg = WalConfig {
        auto_truncate_corrupt_tail: false,
        ..WalConfig::default()
    };
    let mut strict_wal = WorldChunkWal::new(strict_cfg).expect("strict config");
    let err = strict_wal
        .replay_bytes(&tampered)
        .expect_err("strict mode rejects tampering");
    assert_eq!(
        err,
        WalError::HashMismatch {
            offset: record2_start,
            lsn: WalLsn(3),
        }
    );
    assert_eq!(strict_wal.record_count(), 0);
}

#[test]
fn hostile_inputs_prevent_oom_and_never_panic() {
    // 1. Empty input
    let mut wal = WorldChunkWal::new(WalConfig::default()).expect("config");
    let empty_report = wal.replay_bytes(&[]).expect("empty replay");
    assert!(empty_report.is_clean());
    assert_eq!(empty_report.applied_records, 0);
    assert_eq!(empty_report.last_valid_lsn, WalLsn::ZERO);
    assert_eq!(empty_report.last_valid_hash, WAL_GENESIS_HASH);

    // 2. Half header
    let half_header = &WAL_RECORD_MAGIC[..2];
    let half_report = wal.replay_bytes(half_header).expect("half header");
    assert_eq!(half_report.applied_records, 0);
    assert_eq!(half_report.truncated_tail_bytes, 2);
    assert_eq!(
        half_report.corruption.expect("corruption").kind,
        WalCorruptionKind::TruncatedHeader
    );

    // 3. Declared huge payload_len (u32::MAX) must NOT OOM allocate
    let mut huge_len_frame = vec![0_u8; WAL_MIN_RECORD_LEN];
    huge_len_frame[0..4].copy_from_slice(&WAL_RECORD_MAGIC);
    huge_len_frame[4..6].copy_from_slice(&WAL_FORMAT_VERSION.to_le_bytes());
    huge_len_frame[6..8].copy_from_slice(&0_u16.to_le_bytes());
    huge_len_frame[8..16].copy_from_slice(&1_u64.to_le_bytes());
    huge_len_frame[16..48].copy_from_slice(&WAL_GENESIS_HASH);
    huge_len_frame[48..52].copy_from_slice(&u32::MAX.to_le_bytes());

    let huge_report = wal
        .replay_bytes(&huge_len_frame)
        .expect("huge len auto-truncate");
    assert_eq!(huge_report.applied_records, 0);
    assert_eq!(huge_report.truncated_tail_bytes, huge_len_frame.len());
    assert_eq!(
        huge_report.corruption.expect("corruption").kind,
        WalCorruptionKind::DeclaredLengthExceedsLimit
    );

    let strict_cfg = WalConfig {
        max_record_bytes: 256,
        max_uncompacted_records: 8,
        auto_truncate_corrupt_tail: false,
    };
    let mut strict_wal = WorldChunkWal::new(strict_cfg).expect("strict config");
    assert!(matches!(
        strict_wal.replay_bytes(&huge_len_frame),
        Err(WalError::RecordTooLarge { .. })
    ));

    // 4. Bad magic & unsupported version
    let mut bad_magic = huge_len_frame.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(matches!(
        strict_wal.replay_bytes(&bad_magic),
        Err(WalError::InvalidMagic { offset: 0, .. })
    ));

    let mut bad_ver = huge_len_frame;
    bad_ver[4..6].copy_from_slice(&99_u16.to_le_bytes());
    bad_ver[48..52].copy_from_slice(&0_u32.to_le_bytes());
    assert!(matches!(
        strict_wal.replay_bytes(&bad_ver),
        Err(WalError::UnsupportedVersion {
            offset: 0,
            found: 99
        })
    ));
}

#[test]
fn compaction_reduces_size_and_preserves_bit_exact_logical_state_hash() {
    let mut wal = WorldChunkWal::new(WalConfig {
        max_record_bytes: 64 * 1024,
        max_uncompacted_records: 10,
        auto_truncate_corrupt_tail: true,
    })
    .expect("config");

    let c_keep_a = ChunkCoord::new(1, 0, -2);
    let c_keep_b = ChunkCoord::new(-4, 3, 5);
    let c_deleted = ChunkCoord::new(9, 9, 9);

    for round in 0_u8..20 {
        wal.append_op(WalOp::PutChunkPatch {
            coord: c_keep_a,
            bytes: vec![round; 64],
        })
        .expect("put a");
        wal.append_op(WalOp::PutChunkPatch {
            coord: c_deleted,
            bytes: vec![round.wrapping_add(1); 128],
        })
        .expect("put deleted");
    }
    wal.append_op(WalOp::PutChunkPatch {
        coord: c_keep_b,
        bytes: vec![0x55; 48],
    })
    .expect("put b");
    wal.append_op(WalOp::DeleteChunk { coord: c_deleted })
        .expect("delete");

    assert!(wal.needs_compaction());

    // Replay original uncompacted stream
    let original_bytes = wal.raw_bytes().to_vec();
    let mut original_replayed = WorldChunkWal::new(*wal.config()).expect("config");
    let original_report = original_replayed
        .replay_bytes(&original_bytes)
        .expect("replay original");
    assert!(original_report.is_clean());

    // Compact to baseline
    let compact_report = wal.compact_to_baseline().expect("compact");
    assert_eq!(compact_report.active_chunks, 2);
    assert!(compact_report.bytes_after < compact_report.bytes_before);
    assert!(compact_report.records_after < compact_report.records_before);
    assert!(!wal.needs_compaction());

    // Replay compacted stream
    let compacted_bytes = wal.raw_bytes().to_vec();
    let mut compacted_replayed = WorldChunkWal::new(*wal.config()).expect("config");
    let compacted_report = compacted_replayed
        .replay_bytes(&compacted_bytes)
        .expect("replay compacted");
    assert!(compacted_report.is_clean());

    // Logical chunk state hash MUST be bit-for-bit identical.
    assert_eq!(
        original_replayed.logical_state_hash(),
        compacted_replayed.logical_state_hash()
    );
    assert_eq!(
        original_report.logical_state_hash,
        compacted_report.logical_state_hash
    );
    assert_eq!(original_replayed.chunks(), compacted_replayed.chunks());
}

#[test]
fn pie_participant_zero_residue_reset_and_snapshot_restore() {
    assert_eq!(WORLD_CHUNK_WAL_DOMAIN, "unbound.persist.world_chunk_wal.v1");

    let mut wal = WorldChunkWal::new(WalConfig::default()).expect("config");
    let initial_hash = PieParticipant::state_hash(&wal);

    // Capture empty snapshot, mutate during PIE, then reset -> matches initial hash.
    wal.capture_pie_snapshot();
    wal.append_op(WalOp::PutChunkPatch {
        coord: ChunkCoord::new(4, 5, 6),
        bytes: vec![1, 2, 3, 4, 5],
    })
    .expect("pie write");
    assert_ne!(PieParticipant::state_hash(&wal), initial_hash);

    wal.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&wal), initial_hash);
    assert_eq!(wal.last_lsn(), WalLsn::ZERO);
    assert_eq!(wal.tail_hash(), WAL_GENESIS_HASH);
    assert!(wal.chunks().is_empty());
    assert!(wal.raw_bytes().is_empty());

    // Also verify snapshot -> mutate -> restore roundtrip.
    wal.append_op(WalOp::PutChunkPatch {
        coord: ChunkCoord::new(1, 1, 1),
        bytes: vec![7, 7, 7],
    })
    .expect("pre-pie write");
    let pre_pie_hash = PieParticipant::state_hash(&wal);
    wal.capture_pie_snapshot();

    wal.append_op(WalOp::PutChunkPatch {
        coord: ChunkCoord::new(2, 2, 2),
        bytes: vec![8, 8, 8],
    })
    .expect("during-pie write");
    assert_ne!(PieParticipant::state_hash(&wal), pre_pie_hash);

    wal.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&wal), pre_pie_hash);
    assert!(wal.chunk(ChunkCoord::new(2, 2, 2)).is_none());
    assert_eq!(wal.chunk(ChunkCoord::new(1, 1, 1)), Some(&[7_u8, 7, 7][..]));
}
