use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;
use unbound_engine_persist::{
    ChunkDigest, CompressedChunkRecord, CompressionCodec, CompressionLedgerConfig,
    CompressionLedgerError, SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION, SaveBlockManifest,
    SaveCompressionLedger, decode_deterministic_rle, encode_deterministic_rle,
};

fn build_config(
    chunk_size: usize,
    max_expanded_bytes: usize,
    max_chunk_count: usize,
) -> CompressionLedgerConfig {
    match CompressionLedgerConfig::new(chunk_size, max_expanded_bytes, max_chunk_count) {
        Ok(cfg) => cfg,
        Err(err) => panic!("expected valid config, got {err}"),
    }
}

fn build_ledger(
    chunk_size: usize,
    max_expanded_bytes: usize,
    max_chunk_count: usize,
) -> SaveCompressionLedger {
    let cfg = build_config(chunk_size, max_expanded_bytes, max_chunk_count);
    match SaveCompressionLedger::new(cfg) {
        Ok(ledger) => ledger,
        Err(err) => panic!("expected valid ledger, got {err}"),
    }
}

#[test]
fn deduplicates_repeated_chunks_and_tracks_compression_stats() {
    let mut ledger = build_ledger(64, 4096, 64);

    let repeated_block = vec![0xAA_u8; 64];
    let distinct_block: Vec<u8> = (0_u8..64_u8).collect();
    let mut payload = Vec::new();
    payload.extend_from_slice(&repeated_block);
    payload.extend_from_slice(&distinct_block);
    payload.extend_from_slice(&repeated_block);
    payload.extend_from_slice(&repeated_block);

    let Ok(manifest) = ledger.ingest_payload(&payload) else {
        panic!("ingest_payload must succeed");
    };

    assert_eq!(
        manifest.schema_version,
        SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION
    );
    assert_eq!(manifest.chunk_count(), 4);
    assert_eq!(manifest.unique_chunk_count(), 2);
    assert_eq!(manifest.total_raw_bytes, 256);
    assert_eq!(manifest.chunks[0], manifest.chunks[2]);
    assert_eq!(manifest.chunks[0], manifest.chunks[3]);
    assert_ne!(manifest.chunks[0], manifest.chunks[1]);

    let stats = ledger.stats();
    assert_eq!(stats.unique_chunks, 2);
    assert_eq!(stats.total_ingested_chunks, 4);
    assert_eq!(stats.deduplicated_chunk_hits, 2);
    assert_eq!(stats.rle_chunk_count, 1);
    assert_eq!(stats.raw_chunk_count, 1);
    assert!(stats.total_compressed_bytes_stored < stats.total_raw_bytes_stored);

    let Some(rle_record) = ledger.get_chunk(&manifest.chunks[0]) else {
        panic!("repeated block record must exist");
    };
    assert_eq!(rle_record.codec, CompressionCodec::DeterministicRle);
    assert!(rle_record.compressed_len() < rle_record.raw_len);

    let Some(raw_record) = ledger.get_chunk(&manifest.chunks[1]) else {
        panic!("incompressible block record must exist");
    };
    assert_eq!(raw_record.codec, CompressionCodec::Raw);
    assert_eq!(raw_record.compressed_len(), raw_record.raw_len);

    let Ok(restored) = ledger.reconstruct_payload(&manifest) else {
        panic!("reconstruct_payload must succeed");
    };
    assert_eq!(restored, payload);
    assert!(ledger.verify_manifest_integrity(&manifest).is_ok());
}

#[test]
fn rle_and_raw_roundtrip_is_byte_exact_across_edge_patterns() {
    let mut ledger = build_ledger(256, 8192, 64);

    let mut patterns: Vec<Vec<u8>> = vec![
        vec![0x00_u8; 1],
        vec![0x7F_u8; 2],
        vec![0x7F_u8; 3],
        vec![0x42_u8; 130],
        vec![0x42_u8; 131],
        vec![0x42_u8; 260],
        (0_u8..=255_u8).collect(),
    ];

    let mut mixed = Vec::new();
    for i in 0_u8..135_u8 {
        mixed.push(i);
    }
    mixed.extend(std::iter::repeat_n(0xEE_u8, 40));
    mixed.extend_from_slice(&[1, 2, 2, 3, 4, 4, 4, 5]);
    mixed.extend(std::iter::repeat_n(0x11_u8, 200));
    patterns.push(mixed);

    for pattern in patterns {
        let digest = ChunkDigest::from_bytes(&pattern);
        let encoded = encode_deterministic_rle(&pattern);
        let Ok(decoded_rle) = decode_deterministic_rle(digest, &encoded, pattern.len(), 8192)
        else {
            panic!("direct RLE roundtrip must succeed");
        };
        assert_eq!(decoded_rle, pattern);

        let Ok(manifest) = ledger.ingest_payload(&pattern) else {
            panic!("ledger ingest must succeed for edge pattern");
        };
        let Ok(reconstructed) = ledger.reconstruct_payload(&manifest) else {
            panic!("ledger reconstruct must succeed for edge pattern");
        };
        assert_eq!(reconstructed, pattern);
    }
}

#[test]
fn rejects_invalid_config_empty_payload_and_capacity_limits_without_panic() {
    assert_eq!(
        CompressionLedgerConfig::new(0, 1024, 16),
        Err(CompressionLedgerError::ZeroChunkSize)
    );
    assert_eq!(
        CompressionLedgerConfig::new(64, 0, 16),
        Err(CompressionLedgerError::InvalidMaxExpandedBytes)
    );
    assert_eq!(
        CompressionLedgerConfig::new(64, 1024, 0),
        Err(CompressionLedgerError::InvalidMaxChunkCount)
    );
    assert_eq!(
        CompressionLedgerConfig::new(2048, 1024, 16),
        Err(CompressionLedgerError::ChunkSizeExceedsMaxExpandedBytes {
            chunk_size: 2048,
            max_expanded_bytes: 1024,
        })
    );

    let mut ledger = build_ledger(32, 128, 3);
    assert_eq!(
        ledger.ingest_payload(&[]),
        Err(CompressionLedgerError::EmptyPayload)
    );
    assert_eq!(
        ledger.ingest_payload(&[1_u8; 129]),
        Err(CompressionLedgerError::PayloadTooLarge {
            actual: 129,
            max_allowed: 128,
        })
    );
    assert_eq!(
        ledger.ingest_payload(&[1_u8; 128]),
        Err(CompressionLedgerError::ChunkCountExceeded {
            actual: 4,
            max_allowed: 3,
        })
    );
    assert_eq!(ledger.stats().unique_chunks, 0);

    let mut distinct_payload = Vec::new();
    for block_idx in 0_u8..3_u8 {
        distinct_payload.extend(std::iter::repeat_n(block_idx, 32));
    }
    assert!(ledger.ingest_payload(&distinct_payload).is_ok());

    let before_overflow_hash = ledger.state_hash();
    let overflow_payload = vec![0x99_u8; 32];
    assert_eq!(
        ledger.ingest_payload(&overflow_payload),
        Err(CompressionLedgerError::ChunkPoolCapacityExceeded {
            required: 4,
            max_allowed: 3,
        })
    );
    assert_eq!(ledger.state_hash(), before_overflow_hash);
}

#[test]
fn detects_tampered_bits_truncated_rle_missing_chunks_and_compression_bombs() {
    let cfg = build_config(64, 256, 8);
    let mut ledger = match SaveCompressionLedger::new(cfg) {
        Ok(l) => l,
        Err(err) => panic!("ledger init failed: {err}"),
    };

    let payload = [vec![0x5A_u8; 64], (0_u8..64_u8).collect()].concat();
    let Ok(manifest) = ledger.ingest_payload(&payload) else {
        panic!("ingest must succeed");
    };

    let mut bad_schema = manifest.clone();
    bad_schema.schema_version = 99;
    assert_eq!(
        ledger.reconstruct_payload(&bad_schema),
        Err(CompressionLedgerError::UnsupportedSchemaVersion {
            expected: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
            actual: 99,
        })
    );

    let empty_manifest = SaveBlockManifest {
        schema_version: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
        chunks: Vec::new(),
        total_raw_bytes: 0,
    };
    assert_eq!(
        ledger.reconstruct_payload(&empty_manifest),
        Err(CompressionLedgerError::EmptyPayload)
    );

    let missing_digest = ChunkDigest::from_bytes(b"never-stored");
    let missing_manifest = SaveBlockManifest {
        schema_version: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
        chunks: vec![missing_digest],
        total_raw_bytes: 12,
    };
    assert_eq!(
        ledger.reconstruct_payload(&missing_manifest),
        Err(CompressionLedgerError::MissingChunk {
            digest: missing_digest,
        })
    );

    let bomb_manifest = SaveBlockManifest {
        schema_version: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
        chunks: vec![manifest.chunks[0]; 5],
        total_raw_bytes: 320,
    };
    assert_eq!(
        ledger.reconstruct_payload(&bomb_manifest),
        Err(CompressionLedgerError::PayloadTooLarge {
            actual: 320,
            max_allowed: 256,
        })
    );

    let too_many_chunks_manifest = SaveBlockManifest {
        schema_version: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
        chunks: vec![manifest.chunks[0]; 9],
        total_raw_bytes: 64,
    };
    assert_eq!(
        ledger.reconstruct_payload(&too_many_chunks_manifest),
        Err(CompressionLedgerError::ChunkCountExceeded {
            actual: 9,
            max_allowed: 8,
        })
    );

    let mut tampered_rle_map = ledger.chunks().clone();
    if let Some(rec) = tampered_rle_map.get_mut(&manifest.chunks[0])
        && let Some(last) = rec.compressed_bytes.last_mut()
    {
        *last ^= 0x01;
    }
    let Ok(tampered_rle_ledger) = SaveCompressionLedger::from_parts(cfg, tampered_rle_map) else {
        panic!("from_parts must succeed");
    };
    assert!(matches!(
        tampered_rle_ledger.reconstruct_payload(&manifest),
        Err(CompressionLedgerError::DigestMismatch { .. })
    ));

    let mut tampered_raw_map = ledger.chunks().clone();
    if let Some(rec) = tampered_raw_map.get_mut(&manifest.chunks[1]) {
        rec.compressed_bytes[10] ^= 0x80;
    }
    let Ok(tampered_raw_ledger) = SaveCompressionLedger::from_parts(cfg, tampered_raw_map) else {
        panic!("from_parts must succeed");
    };
    assert!(matches!(
        tampered_raw_ledger.reconstruct_payload(&manifest),
        Err(CompressionLedgerError::DigestMismatch { .. })
    ));

    let mut truncated_rle_map = ledger.chunks().clone();
    if let Some(rec) = truncated_rle_map.get_mut(&manifest.chunks[0]) {
        rec.compressed_bytes.truncate(1);
    }
    let Ok(truncated_rle_ledger) = SaveCompressionLedger::from_parts(cfg, truncated_rle_map) else {
        panic!("from_parts must succeed");
    };
    assert!(matches!(
        truncated_rle_ledger.reconstruct_payload(&manifest),
        Err(CompressionLedgerError::MalformedRleStream { .. })
    ));

    let bomb_digest = ChunkDigest::from_bytes(b"bomb");
    let mut bomb_map = BTreeMap::new();
    bomb_map.insert(
        bomb_digest,
        CompressedChunkRecord {
            codec: CompressionCodec::DeterministicRle,
            raw_len: 64,
            compressed_bytes: vec![0xFF, 0x00, 0xFF, 0x00],
            digest: bomb_digest,
        },
    );
    let Ok(rle_bomb_ledger) = SaveCompressionLedger::from_parts(cfg, bomb_map) else {
        panic!("from_parts must succeed");
    };
    let single_bomb_manifest = SaveBlockManifest {
        schema_version: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
        chunks: vec![bomb_digest],
        total_raw_bytes: 64,
    };
    assert!(matches!(
        rle_bomb_ledger.reconstruct_payload(&single_bomb_manifest),
        Err(CompressionLedgerError::DeclaredExpandedLengthExceeded { .. })
    ));

    let mut declared_bomb_map = BTreeMap::new();
    declared_bomb_map.insert(
        bomb_digest,
        CompressedChunkRecord {
            codec: CompressionCodec::DeterministicRle,
            raw_len: 100_000,
            compressed_bytes: vec![0x80, 0x00],
            digest: bomb_digest,
        },
    );
    let Ok(declared_bomb_ledger) = SaveCompressionLedger::from_parts(cfg, declared_bomb_map) else {
        panic!("from_parts must succeed");
    };
    assert!(matches!(
        declared_bomb_ledger.verify_chunk(bomb_digest),
        Err(CompressionLedgerError::DeclaredExpandedLengthExceeded {
            declared: 100_000,
            max_allowed: 64,
            ..
        })
    ));
}

#[test]
fn dual_run_state_hash_is_bit_identical_and_pie_leaves_zero_residue() {
    let cfg = build_config(64, 4096, 32);
    let payload_a = [vec![0x33_u8; 128], (10_u8..74_u8).collect()].concat();
    let payload_b = [vec![0x77_u8; 64], vec![0x33_u8; 64]].concat();

    let mut ledger_a = match SaveCompressionLedger::new(cfg) {
        Ok(l) => l,
        Err(err) => panic!("ledger A init failed: {err}"),
    };
    let mut ledger_b = match SaveCompressionLedger::new(cfg) {
        Ok(l) => l,
        Err(err) => panic!("ledger B init failed: {err}"),
    };

    assert_eq!(ledger_a.state_hash(), ledger_b.state_hash());
    assert!(ledger_a.ingest_payload(&payload_a).is_ok());
    assert!(ledger_b.ingest_payload(&payload_a).is_ok());
    assert_eq!(ledger_a.state_hash(), ledger_b.state_hash());

    assert!(ledger_a.ingest_payload(&payload_b).is_ok());
    assert!(ledger_b.ingest_payload(&payload_b).is_ok());
    assert_eq!(ledger_a.state_hash(), ledger_b.state_hash());

    let baseline_hash = PieParticipant::state_hash(&ledger_a);
    let baseline_stats = ledger_a.stats();
    assert_eq!(ledger_a.participant_name(), "SaveCompressionLedger");

    ledger_a.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&ledger_a), baseline_hash);

    let pie_transient = vec![0xCC_u8; 192];
    assert!(ledger_a.ingest_payload(&pie_transient).is_ok());
    assert_ne!(PieParticipant::state_hash(&ledger_a), baseline_hash);
    assert!(ledger_a.stats().unique_chunks > baseline_stats.unique_chunks);

    ledger_a.reset_pie_state();
    assert_eq!(ledger_a.stats().unique_chunks, 0);
    assert_ne!(PieParticipant::state_hash(&ledger_a), baseline_hash);

    ledger_a.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&ledger_a), baseline_hash);
    assert_eq!(ledger_a.stats(), baseline_stats);

    ledger_a.restore_pie_snapshot();
    assert_eq!(ledger_a.stats().unique_chunks, 0);
}
