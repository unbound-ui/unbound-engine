use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, CloudSlotSnapshot, CloudSyncDecision, ConflictResolution,
    DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PAYLOAD_BYTES, ENVELOPE_FIXED_HEADER_LEN,
    ENVELOPE_MAGIC, ENVELOPE_VERSION, EnvelopeScratch, InMemoryCloudSyncAdapter,
    MAX_LINEAGE_ANCESTORS, PayloadEncoding, PersistError, ReadSource, SaveCodec, SaveLineage,
    SaveSlotManager, SaveSlotStore, SlotHealth, SlotPreview, SlotSelfHealAction,
    VersionedSubPayload, atomic_write_with_backup, backup_path_for, cleanup_stale_temp_files,
    compute_content_digest, compute_content_digest_hex, compute_content_digest_hex_into,
    conflict_file_path, conflicts_dir_for, decode_envelope, decode_envelope_frame_borrowed,
    encode_envelope, encode_envelope_into, encode_envelope_with_payload_into, encode_payload,
    encode_payload_into, evaluate_cloud_sync, secondary_backup_path_for, temp_path_for,
    validate_payload_structure, verify_content_digest, verify_envelope_frame_integrity_with_limit,
    verify_envelope_integrity,
};

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

// SAFETY: Delegates directly to `std::alloc::System` and only updates thread-local counters.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
                let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size()));
            }
        });
        // SAFETY: Forwarded directly to the system allocator with the same layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarded directly to the system allocator with the same pointer and layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
                let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + new_size));
            }
        });
        // SAFETY: Forwarded directly to the system allocator with identical invariants.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn measure_allocs<F: FnOnce()>(f: F) -> (usize, usize) {
    ALLOC_COUNT.with(|c| c.set(0));
    ALLOC_BYTES.with(|b| b.set(0));
    COUNTING_ENABLED.with(|e| e.set(true));
    f();
    COUNTING_ENABLED.with(|e| e.set(false));
    (ALLOC_COUNT.with(Cell::get), ALLOC_BYTES.with(Cell::get))
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixedSnapshot {
    tick: u64,
    health: i32,
    stamina: i32,
    pos_x: f32,
    pos_y: f32,
    pos_z: f64,
    flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotSaveState {
    revision: u64,
    chapter: String,
    gold: u64,
}

fn sample_fixed_snapshot_with_neg_zero() -> FixedSnapshot {
    FixedSnapshot {
        tick: 42_000,
        health: 100,
        stamina: 85,
        pos_x: -0.0_f32,
        pos_y: 12.5_f32,
        pos_z: -0.0_f64,
        flags: 0x00ff_1024,
    }
}

fn sample_preview_with_tags(label: &str) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("chapter"), String::from("04"));
    tags.insert(String::from("difficulty"), String::from("nightmare"));
    tags.insert(String::from("region"), String::from("bastion_core"));
    SlotPreview {
        label: String::from(label),
        playtime_ticks: 180_000,
        saved_epoch_secs: 1_760_000_000,
        tags,
    }
}

#[test]
fn steady_state_frame_encode_decode_checksum_and_scratch_are_zero_alloc() {
    let snapshot = sample_fixed_snapshot_with_neg_zero();
    let preview = sample_preview_with_tags("bastion_checkpoint");

    let mut payload_buf = Vec::with_capacity(512);
    let mut envelope_buf = Vec::with_capacity(1024);
    let mut scratch = EnvelopeScratch::with_capacity(1024);
    let mut checksum_buf = Vec::with_capacity(64);
    let mut checksum_hex = String::with_capacity(64);
    let mut content_digest_hex = String::with_capacity(64);

    // Register a multi-step migration chain to verify cycle-check does not allocate on steady decode.
    let mut codec: SaveCodec<FixedSnapshot> =
        SaveCodec::new(4, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);
    codec
        .migrations_mut()
        .register_raw(1, |_enc, bytes| Ok(bytes.to_vec()))
        .register_raw(2, |_enc, bytes| Ok(bytes.to_vec()))
        .register_raw(3, |_enc, bytes| Ok(bytes.to_vec()));

    // Warm up reusable buffers once before entering zero-alloc steady state.
    encode_payload_into(&snapshot, PayloadEncoding::MsgPackNamed, &mut payload_buf)
        .expect("warmup payload encode");
    encode_envelope_into(
        4,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
        &preview,
        &payload_buf,
        &mut envelope_buf,
    )
    .expect("warmup envelope_into");
    let _ = scratch
        .encode_envelope_with_payload(
            4,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
            &preview,
            &snapshot,
        )
        .expect("warmup scratch encode");
    assert_eq!(scratch.as_slice(), envelope_buf.as_slice());

    for checksum_kind in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
        // 1. Payload encoding with -0.0_f32 and -0.0_f64 canonicalization: 0 allocs.
        let (allocs, bytes) = measure_allocs(|| {
            encode_payload_into(&snapshot, PayloadEncoding::MsgPackNamed, &mut payload_buf)
                .expect("steady encode_payload_into");
        });
        assert_eq!(
            (allocs, bytes),
            (0, 0),
            "encode_payload_into with -0.0 values must allocate 0 bytes"
        );

        // 2. Envelope encoding into reusable buffer (split and fused): 0 allocs.
        let (allocs, bytes) = measure_allocs(|| {
            encode_envelope_into(
                4,
                PayloadEncoding::MsgPackNamed,
                checksum_kind,
                &preview,
                &payload_buf,
                &mut envelope_buf,
            )
            .expect("steady encode_envelope_into");
            encode_envelope_with_payload_into(
                4,
                PayloadEncoding::MsgPackNamed,
                checksum_kind,
                &preview,
                &snapshot,
                &mut envelope_buf,
            )
            .expect("steady encode_envelope_with_payload_into");
        });
        assert_eq!(
            (allocs, bytes),
            (0, 0),
            "encode_envelope_into ({checksum_kind:?}) must allocate 0 bytes"
        );

        // 3. Fused envelope + payload encoding via EnvelopeScratch & SaveCodec::encode_into: 0 allocs.
        let (allocs, bytes) = measure_allocs(|| {
            let encoded = scratch
                .encode_envelope_with_payload(
                    4,
                    PayloadEncoding::MsgPackNamed,
                    checksum_kind,
                    &preview,
                    &snapshot,
                )
                .expect("steady scratch encode");
            assert_eq!(encoded, envelope_buf.as_slice());
        });
        assert_eq!(
            (allocs, bytes),
            (0, 0),
            "EnvelopeScratch::encode_envelope_with_payload ({checksum_kind:?}) must allocate 0 bytes"
        );

        let (allocs, bytes) = measure_allocs(|| {
            codec
                .encode_with_into(
                    &snapshot,
                    &preview,
                    PayloadEncoding::MsgPackNamed,
                    checksum_kind,
                    &mut envelope_buf,
                )
                .expect("steady codec.encode_with_into");
        });
        assert_eq!(
            (allocs, bytes),
            (0, 0),
            "SaveCodec::encode_with_into ({checksum_kind:?}) must allocate 0 bytes"
        );

        // 4. Checksum compute_into, compute_hex_into, verify, content digest: 0 allocs.
        let expected_digest = compute_content_digest(&envelope_buf);
        let expected_digest_hex = compute_content_digest_hex(&envelope_buf);
        let (allocs, bytes) = measure_allocs(|| {
            checksum_kind.compute_into(&envelope_buf, &mut checksum_buf);
            checksum_kind.compute_hex_into(&envelope_buf, &mut checksum_hex);
            checksum_kind
                .verify(&envelope_buf, &checksum_buf)
                .expect("checksum verify");
            let digest = compute_content_digest(&envelope_buf);
            assert_eq!(digest, expected_digest);
            compute_content_digest_hex_into(&envelope_buf, &mut content_digest_hex);
            verify_content_digest(&envelope_buf, &digest).expect("content digest verify");
        });
        assert_eq!(
            (allocs, bytes),
            (0, 0),
            "checksum and content digest hot path ({checksum_kind:?}) must allocate 0 bytes"
        );
        assert_eq!(content_digest_hex, expected_digest_hex);

        // 5. Borrowed frame decode + full integrity check with populated SlotPreview tags: 0 allocs.
        let (allocs, bytes) = measure_allocs(|| {
            let frame = decode_envelope_frame_borrowed(&envelope_buf, DEFAULT_MAX_PAYLOAD_BYTES)
                .expect("borrowed frame decode");
            assert_eq!(frame.schema_version, 4);
            assert_eq!(frame.checksum_kind, checksum_kind);
            let (verified_frame, digest) = verify_envelope_frame_integrity_with_limit(
                &envelope_buf,
                DEFAULT_MAX_PAYLOAD_BYTES,
            )
            .expect("borrowed frame integrity");
            assert_eq!(verified_frame.payload_bytes, frame.payload_bytes);
            assert_eq!(digest, expected_digest);
            validate_payload_structure(
                frame.payload_bytes,
                frame.encoding,
                DEFAULT_MAX_NESTING_DEPTH,
            )
            .expect("validate payload structure");
        });
        assert_eq!(
            (allocs, bytes),
            (0, 0),
            "decode_envelope_frame_borrowed and integrity check ({checksum_kind:?}) must allocate 0 bytes"
        );

        // 6. SaveCodec borrowed payload decode (including migration cycle check): 0 allocs.
        let (allocs, bytes) = measure_allocs(|| {
            let (frame, decoded) = codec
                .decode_payload_borrowed_with_limit(&envelope_buf, DEFAULT_MAX_PAYLOAD_BYTES)
                .expect("borrowed codec decode");
            assert_eq!(frame.schema_version, 4);
            assert_eq!(decoded.tick, snapshot.tick);
            assert_eq!(decoded.pos_x.to_bits(), 0.0_f32.to_bits());
            assert_eq!(decoded.pos_z.to_bits(), 0.0_f64.to_bits());
        });
        assert_eq!(
            (allocs, bytes),
            (0, 0),
            "SaveCodec::decode_payload_borrowed_with_limit ({checksum_kind:?}) must allocate 0 bytes"
        );
    }

    // 7. VersionedSubPayload::verify_integrity hot path: 0 allocs.
    let sub = VersionedSubPayload::encode_typed(
        "inventory",
        2,
        PayloadEncoding::MsgPackNamed,
        &snapshot,
    )
    .expect("encode sub payload");
    let (allocs, bytes) = measure_allocs(|| {
        let _ = sub
            .verify_integrity()
            .expect("sub payload integrity verify");
    });
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "VersionedSubPayload::verify_integrity must allocate 0 bytes"
    );
}

#[test]
fn steady_state_cloud_sync_lineage_digest_and_in_place_advance_are_zero_alloc() {
    // Build a full-depth (MAX_LINEAGE_ANCESTORS) lineage so all String capacities are warmed.
    let mut lineage_in_place = SaveLineage::genesis("dev_alpha_01").expect("genesis");
    let mut lineage_alloc = lineage_in_place.clone();
    for step in 1..=(MAX_LINEAGE_ANCESTORS as u64 + 2) {
        let digest = format!("{step:064x}");
        lineage_in_place
            .advance_in_place("dev_alpha_01", &digest)
            .expect("warmup advance_in_place");
        lineage_alloc = lineage_alloc
            .advance("dev_alpha_01", &digest)
            .expect("warmup advance");
        assert_eq!(lineage_in_place, lineage_alloc);
    }

    let next_digest_a = format!("{:064x}", 1001_u64);
    let next_digest_b = format!("{:064x}", 1002_u64);
    let expected_after_a = lineage_alloc
        .advance("dev_alpha_01", &next_digest_a)
        .expect("expected advance a");
    let expected_after_b = expected_after_a
        .advance("dev_alpha_01", &next_digest_b)
        .expect("expected advance b");

    let mut digest_hex_buf = String::with_capacity(64);
    let (allocs, bytes) = measure_allocs(|| {
        lineage_in_place
            .advance_in_place("dev_alpha_01", &next_digest_a)
            .expect("steady advance a");
        lineage_in_place
            .advance_in_place("dev_alpha_01", &next_digest_b)
            .expect("steady advance b");
        let raw_digest = lineage_in_place
            .compute_lineage_digest()
            .expect("compute lineage digest");
        lineage_in_place
            .compute_lineage_digest_hex_into(&mut digest_hex_buf)
            .expect("compute lineage digest hex into");
        assert_eq!(digest_hex_buf.len(), 64);
        assert!(lineage_in_place.contains_ancestor(&next_digest_b));
        assert!(lineage_in_place.contains_ancestor(&next_digest_a));
        assert_ne!(raw_digest, [0_u8; 32]);
    });
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "steady-state SaveLineage advance_in_place & digest computation must allocate 0 bytes"
    );
    assert_eq!(lineage_in_place, expected_after_b);
    assert_eq!(
        lineage_in_place.compute_lineage_digest().expect("digest a"),
        expected_after_b.compute_lineage_digest().expect("digest b")
    );

    // evaluate_cloud_sync on prepared snapshots must also allocate 0 bytes.
    let local_snap = CloudSlotSnapshot {
        slot_name: String::from("slot_1"),
        content_digest_hex: next_digest_a.clone(),
        schema_version: 4,
        logical_version: expected_after_a.lamport_clock,
        byte_len: 256,
        lineage: expected_after_a,
        preview: sample_preview_with_tags("local"),
    };
    let remote_snap = CloudSlotSnapshot {
        slot_name: String::from("slot_1"),
        content_digest_hex: next_digest_b,
        schema_version: 4,
        logical_version: expected_after_b.lamport_clock,
        byte_len: 256,
        lineage: expected_after_b,
        preview: sample_preview_with_tags("remote"),
    };

    let (allocs, bytes) = measure_allocs(|| {
        let decision = evaluate_cloud_sync(&local_snap, &remote_snap);
        assert_eq!(decision, CloudSyncDecision::FastForwardRemote);
    });
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "evaluate_cloud_sync must allocate 0 bytes"
    );
}

#[test]
fn fault_injection_truncation_every_offset_and_trailing_garbage() {
    let snapshot = sample_fixed_snapshot_with_neg_zero();
    let preview = sample_preview_with_tags("truncation_matrix");

    for encoding in [PayloadEncoding::MsgPackNamed, PayloadEncoding::Ron] {
        let raw_payload = encode_payload(&snapshot, encoding).expect("encode payload");
        for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
            let envelope = encode_envelope(5, encoding, checksum, &preview, &raw_payload)
                .expect("encode envelope");
            assert!(envelope.len() > ENVELOPE_FIXED_HEADER_LEN + checksum.digest_len());

            // Exhaustively truncate at every byte offset from 0 to len - 1.
            for cut in 0..envelope.len() {
                let truncated = &envelope[..cut];
                let err_decode = decode_envelope(truncated);
                assert!(
                    matches!(
                        err_decode,
                        Err(PersistError::TruncatedEnvelope { actual, .. }) if actual == cut
                    ),
                    "encoding={encoding:?} checksum={checksum:?} cut={cut}: expected TruncatedEnvelope, got {err_decode:?}"
                );

                let err_frame =
                    decode_envelope_frame_borrowed(truncated, DEFAULT_MAX_PAYLOAD_BYTES);
                assert!(
                    matches!(
                        err_frame,
                        Err(PersistError::TruncatedEnvelope { actual, .. }) if actual == cut
                    ),
                    "borrowed frame cut={cut}: expected TruncatedEnvelope, got {err_frame:?}"
                );

                let err_verify = verify_envelope_integrity(truncated);
                assert!(
                    matches!(
                        err_verify,
                        Err(PersistError::TruncatedEnvelope { actual, .. }) if actual == cut
                    ),
                    "verify_envelope_integrity cut={cut}: expected TruncatedEnvelope, got {err_verify:?}"
                );
            }

            // Appending trailing garbage bytes must fail with deterministic PayloadLengthMismatch.
            let mut extended = envelope.clone();
            extended.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            assert!(matches!(
                decode_envelope(&extended),
                Err(PersistError::PayloadLengthMismatch { .. })
            ));
            assert!(matches!(
                decode_envelope_frame_borrowed(&extended, DEFAULT_MAX_PAYLOAD_BYTES),
                Err(PersistError::PayloadLengthMismatch { .. })
            ));
        }
    }
}

#[test]
fn fault_injection_single_bit_multi_bit_flips_and_header_corruption_matrix() {
    let snapshot = sample_fixed_snapshot_with_neg_zero();
    let preview = sample_preview_with_tags("bitflip_matrix");
    let raw_payload =
        encode_payload(&snapshot, PayloadEncoding::MsgPackNamed).expect("encode payload");

    for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
        let envelope = encode_envelope(
            2,
            PayloadEncoding::MsgPackNamed,
            checksum,
            &preview,
            &raw_payload,
        )
        .expect("encode envelope");

        // 1. Exhaustive single-bit flip at every byte offset across bit 0 and bit 7.
        for byte_idx in 0..envelope.len() {
            for bit_mask in [0x01_u8, 0x80_u8] {
                let mut corrupted = envelope.clone();
                corrupted[byte_idx] ^= bit_mask;
                let res = decode_envelope_frame_borrowed(&corrupted, DEFAULT_MAX_PAYLOAD_BYTES);
                assert!(
                    res.is_err(),
                    "single-bit flip at byte {byte_idx} mask {bit_mask:#04x} ({checksum:?}) must fail"
                );
                let err = res.expect_err("must be err");
                match byte_idx {
                    0..=3 => assert!(matches!(err, PersistError::InvalidMagic { .. })),
                    4..=5 => {
                        assert!(matches!(
                            err,
                            PersistError::UnsupportedEnvelopeVersion { .. }
                        ));
                    }
                    6 => assert!(matches!(err, PersistError::InvalidEncodingFlag(_))),
                    7 => assert!(matches!(err, PersistError::InvalidCompressionFlag(_))),
                    8 => {
                        assert!(matches!(
                            err,
                            PersistError::InvalidChecksumKind(_)
                                | PersistError::TruncatedEnvelope { .. }
                                | PersistError::PayloadLengthMismatch { .. }
                                | PersistError::ChecksumMismatch { .. }
                        ));
                    }
                    9 => assert!(matches!(err, PersistError::NonZeroReservedByte(_))),
                    10..=11 | 16..=23 => {
                        assert!(matches!(
                            err,
                            PersistError::TruncatedEnvelope { .. }
                                | PersistError::PayloadLengthMismatch { .. }
                                | PersistError::PayloadTooLarge { .. }
                        ));
                    }
                    _ => {
                        assert!(
                            matches!(
                                err,
                                PersistError::ChecksumMismatch { kind, .. } if kind == checksum
                            ),
                            "byte {byte_idx} mask {bit_mask:#04x} ({checksum:?}) expected ChecksumMismatch, got {err:?}"
                        );
                    }
                }
            }
        }

        // 2. Multi-bit burst flips across header, preview, payload, and checksum regions.
        let burst_patterns: &[(usize, &[u8])] = &[
            (12, &[0x55, 0xAA]),
            (ENVELOPE_FIXED_HEADER_LEN, &[0xFF, 0x0F, 0xF0]),
            (envelope.len() / 2, &[0x3C, 0xC3, 0x99, 0x66]),
            (envelope.len() - checksum.digest_len(), &[0xFF, 0xFF]),
            (envelope.len() - 1, &[0xFE]),
        ];
        for (offset, mask_slice) in burst_patterns {
            let mut mutated = envelope.clone();
            for (delta, &mask) in mask_slice.iter().enumerate() {
                if *offset + delta < mutated.len() {
                    mutated[*offset + delta] ^= mask;
                }
            }
            let err = verify_envelope_integrity(&mutated).expect_err("multi-bit burst must fail");
            assert!(
                matches!(err, PersistError::ChecksumMismatch { kind, .. } if kind == checksum),
                "multi-bit burst at offset {offset} ({checksum:?}) expected ChecksumMismatch, got {err:?}"
            );
        }

        // 3. Explicit deterministic error-code checks for corrupted header fields.
        let mut bad_magic = envelope.clone();
        bad_magic[0..4].copy_from_slice(b"CORR");
        assert!(matches!(
            decode_envelope(&bad_magic),
            Err(PersistError::InvalidMagic { found }) if found == *b"CORR"
        ));

        let mut bad_version = envelope.clone();
        bad_version[4..6].copy_from_slice(&(ENVELOPE_VERSION + 42).to_le_bytes());
        assert!(matches!(
            decode_envelope(&bad_version),
            Err(PersistError::UnsupportedEnvelopeVersion {
                found,
                expected: ENVELOPE_VERSION
            }) if found == ENVELOPE_VERSION + 42
        ));

        let mut bad_encoding = envelope.clone();
        bad_encoding[6] = 0x7F;
        assert!(matches!(
            decode_envelope(&bad_encoding),
            Err(PersistError::InvalidEncodingFlag(0x7F))
        ));

        let mut bad_compression = envelope.clone();
        bad_compression[7] = 0x03;
        assert!(matches!(
            decode_envelope(&bad_compression),
            Err(PersistError::InvalidCompressionFlag(0x03))
        ));

        let mut bad_checksum_kind = envelope.clone();
        bad_checksum_kind[8] = 0xEE;
        assert!(matches!(
            decode_envelope(&bad_checksum_kind),
            Err(PersistError::InvalidChecksumKind(0xEE))
        ));

        let mut bad_reserved = envelope.clone();
        bad_reserved[9] = 0x42;
        assert!(matches!(
            decode_envelope(&bad_reserved),
            Err(PersistError::NonZeroReservedByte(0x42))
        ));
    }
}

#[test]
fn fault_injection_conflict_copy_dirty_file_isolation_protects_healthy_slots() {
    let dir_a = TempDir::new().expect("tempdir a");
    let dir_b = TempDir::new().expect("tempdir b");

    let codec: SaveCodec<SlotSaveState> =
        SaveCodec::new(1, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);

    let mut mgr_a = SaveSlotManager::with_device_id(dir_a.path(), "dev_local").expect("mgr a");
    let mut mgr_b = SaveSlotManager::with_device_id(dir_b.path(), "dev_remote").expect("mgr b");
    let mut cloud = InMemoryCloudSyncAdapter::new();

    // Seed an unrelated healthy peer slot on device A that must stay untouched throughout.
    let peer_state = SlotSaveState {
        revision: 1,
        chapter: String::from("sanctuary"),
        gold: 500,
    };
    let peer_report = mgr_a
        .save_slot(
            "peer_healthy",
            &codec,
            &peer_state,
            &sample_preview_with_tags("peer"),
        )
        .expect("save peer slot");

    // Create common ancestor for hero_slot and sync to both devices.
    let base_state = SlotSaveState {
        revision: 1,
        chapter: String::from("prologue"),
        gold: 100,
    };
    mgr_a
        .save_slot(
            "hero_slot",
            &codec,
            &base_state,
            &sample_preview_with_tags("base"),
        )
        .expect("save base");
    let _ = mgr_a
        .sync_slot_with_adapter("hero_slot", &mut cloud)
        .expect("upload base");
    let _ = mgr_b
        .sync_slot_with_adapter("hero_slot", &mut cloud)
        .expect("download base on b");

    // Diverge locally and remotely to produce a true conflict.
    let local_state = SlotSaveState {
        revision: 2,
        chapter: String::from("local_branch"),
        gold: 250,
    };
    let local_report = mgr_a
        .save_slot(
            "hero_slot",
            &codec,
            &local_state,
            &sample_preview_with_tags("local_v2"),
        )
        .expect("save local diverge");
    let local_primary_path = mgr_a.primary_path("hero_slot").expect("primary path");
    let local_primary_bytes_before = fs::read(&local_primary_path).expect("read local primary");

    let remote_state = SlotSaveState {
        revision: 2,
        chapter: String::from("remote_branch"),
        gold: 999,
    };
    mgr_b
        .save_slot(
            "hero_slot",
            &codec,
            &remote_state,
            &sample_preview_with_tags("remote_v2"),
        )
        .expect("save remote diverge");
    let _ = mgr_b
        .sync_slot_with_adapter("hero_slot", &mut cloud)
        .expect("upload remote diverge");

    let sync_outcome = mgr_a
        .sync_slot_with_adapter("hero_slot", &mut cloud)
        .expect("sync should stage conflict");
    assert_eq!(sync_outcome.decision, CloudSyncDecision::TrueConflict);
    let staged = sync_outcome
        .staged_conflict
        .expect("staged conflict must be present");
    assert!(staged.conflict_path.exists());

    // Inject dirty/corrupted conflict copies into conflicts/ directory.
    let conflicts_dir = conflicts_dir_for(dir_a.path());
    assert!(conflicts_dir.exists());

    let dirty_truncated_path =
        conflict_file_path(dir_a.path(), "hero_slot", "dev_rogue_trunc", 99)
            .expect("dirty trunc path");
    fs::write(&dirty_truncated_path, &ENVELOPE_MAGIC[..2]).expect("write dirty truncated conflict");

    let dirty_magic_path = conflict_file_path(dir_a.path(), "hero_slot", "dev_rogue_magic", 100)
        .expect("dirty magic path");
    fs::write(&dirty_magic_path, b"BAD!corrupted_conflict_payload_bytes_0000")
        .expect("write dirty magic conflict");

    // 1. Healthy slots remain completely unaffected and pass full verification.
    let summary = mgr_a.verify_all_slots().expect("verify all slots");
    assert!(summary.all_primary_healthy());
    assert_eq!(summary.healthy_count, 2);

    let loaded_hero = mgr_a
        .load_slot("hero_slot", &codec)
        .expect("load healthy hero_slot");
    assert_eq!(loaded_hero.source, ReadSource::Primary);
    assert_eq!(loaded_hero.loaded.data, local_state);
    assert_eq!(loaded_hero.content_digest, local_report.content_digest);

    let loaded_peer = mgr_a
        .load_slot("peer_healthy", &codec)
        .expect("load healthy peer_healthy");
    assert_eq!(loaded_peer.loaded.data, peer_state);
    assert_eq!(loaded_peer.content_digest, peer_report.content_digest);

    // 2. Attempting to resolve while dirty conflict files are present must fail deterministically
    //    without corrupting the healthy local primary slot.
    let resolve_err = mgr_a
        .resolve_cloud_conflict("hero_slot", ConflictResolution::KeepLocal)
        .expect_err("dirty conflict file must fail resolution deterministically");
    assert!(matches!(
        resolve_err,
        PersistError::TruncatedEnvelope { .. }
            | PersistError::InvalidMagic { .. }
            | PersistError::ChecksumMismatch { .. }
    ));

    let local_primary_bytes_after_err =
        fs::read(&local_primary_path).expect("read local primary after failed resolve");
    assert_eq!(
        local_primary_bytes_after_err, local_primary_bytes_before,
        "failed conflict resolution must never alter healthy local primary slot"
    );

    // 3. After removing the injected dirty conflict files, resolving the legitimate staged
    //    conflict succeeds cleanly and preserves the peer slot.
    fs::remove_file(&dirty_truncated_path).expect("remove dirty trunc");
    fs::remove_file(&dirty_magic_path).expect("remove dirty magic");

    let resolved = mgr_a
        .resolve_cloud_conflict(
            "hero_slot",
            ConflictResolution::KeepBothForkNewSlot {
                new_slot_name: String::from("hero_slot_fork"),
            },
        )
        .expect("resolve legitimate conflict");
    assert_eq!(resolved.forked_slot_name.as_deref(), Some("hero_slot_fork"));
    assert!(
        mgr_a
            .list_pending_conflicts("hero_slot")
            .expect("list conflicts")
            .is_empty()
    );

    let fork_loaded = mgr_a
        .load_slot("hero_slot_fork", &codec)
        .expect("load forked slot");
    assert_eq!(fork_loaded.loaded.data, remote_state);

    let peer_still_healthy = mgr_a
        .load_slot("peer_healthy", &codec)
        .expect("peer slot intact");
    assert_eq!(peer_still_healthy.loaded.data, peer_state);
    assert_eq!(
        peer_still_healthy.content_digest,
        peer_report.content_digest
    );
}

#[test]
fn fault_injection_multi_round_atomic_overwrite_rollback_and_quarantine() {
    let dir = TempDir::new().expect("tempdir");
    let codec: SaveCodec<SlotSaveState> =
        SaveCodec::new(1, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);
    let mut mgr = SaveSlotManager::with_device_id(dir.path(), "dev_atomic").expect("mgr");
    let store = SaveSlotStore::new(dir.path());

    // Keep an independent healthy slot untouched across all fault rounds.
    let untouched_state = SlotSaveState {
        revision: 77,
        chapter: String::from("untouched_citadel"),
        gold: 7777,
    };
    let untouched_report = mgr
        .save_slot(
            "untouched_slot",
            &codec,
            &untouched_state,
            &sample_preview_with_tags("untouched"),
        )
        .expect("save untouched slot");
    let untouched_path = mgr.primary_path("untouched_slot").expect("untouched path");
    let untouched_bytes = fs::read(&untouched_path).expect("read untouched");

    // Multi-round atomic overwrites (v1 -> v2 -> v3 -> v4) to build primary + .bak + .bak2.
    let mut states = Vec::new();
    let mut reports = Vec::new();
    for rev in 1..=4_u64 {
        let state = SlotSaveState {
            revision: rev,
            chapter: format!("round_{rev}"),
            gold: rev * 100,
        };
        let report = mgr
            .save_slot(
                "campaign",
                &codec,
                &state,
                &sample_preview_with_tags(&format!("round_{rev}")),
            )
            .expect("atomic overwrite round");
        states.push(state);
        reports.push(report);
    }

    let primary_path = mgr.primary_path("campaign").expect("campaign primary");
    let bak1_path = backup_path_for(&primary_path);
    let bak2_path = secondary_backup_path_for(&primary_path);
    assert!(primary_path.exists());
    assert!(bak1_path.exists());
    assert!(bak2_path.exists());

    let healthy_v4_bytes = fs::read(&primary_path).expect("read v4");
    let healthy_v3_bytes = fs::read(&bak1_path).expect("read v3");
    let healthy_v2_bytes = fs::read(&bak2_path).expect("read v2");

    // Round A: Attempt atomic overwrites with truncated, bit-flipped, bad-magic, and bad-version payloads.
    let mut bit_flipped = healthy_v4_bytes.clone();
    let mid = bit_flipped.len() / 2;
    bit_flipped[mid] ^= 0x01;

    let mut bad_magic = healthy_v4_bytes.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");

    let mut bad_version = healthy_v4_bytes.clone();
    bad_version[4..6].copy_from_slice(&(ENVELOPE_VERSION + 5).to_le_bytes());

    let rejected_inputs: &[(&[u8], &str)] = &[
        (&healthy_v4_bytes[..healthy_v4_bytes.len() / 2], "truncated"),
        (&bit_flipped, "bit_flipped"),
        (&bad_magic, "bad_magic"),
        (&bad_version, "bad_version"),
    ];

    for (bad_bytes, label) in rejected_inputs {
        let err = atomic_write_with_backup(&primary_path, bad_bytes)
            .expect_err("corrupted envelope must be rejected before touching disk");
        assert!(
            matches!(
                err,
                PersistError::TruncatedEnvelope { .. }
                    | PersistError::ChecksumMismatch { .. }
                    | PersistError::InvalidMagic { .. }
                    | PersistError::UnsupportedEnvelopeVersion { .. }
            ),
            "rejected case {label} returned unexpected error: {err:?}"
        );
        let store_err = store
            .write_atomic("campaign", bad_bytes)
            .expect_err("SaveSlotStore::write_atomic must reject corrupted envelope");
        assert!(matches!(
            store_err,
            PersistError::TruncatedEnvelope { .. }
                | PersistError::ChecksumMismatch { .. }
                | PersistError::InvalidMagic { .. }
                | PersistError::UnsupportedEnvelopeVersion { .. }
        ));
    }

    // Verify all three healthy generations are byte-for-byte unchanged and no stale .tmp files exist.
    assert_eq!(fs::read(&primary_path).expect("v4 intact"), healthy_v4_bytes);
    assert_eq!(fs::read(&bak1_path).expect("v3 intact"), healthy_v3_bytes);
    assert_eq!(fs::read(&bak2_path).expect("v2 intact"), healthy_v2_bytes);
    assert!(
        cleanup_stale_temp_files(dir.path())
            .expect("no stale temps")
            .is_empty()
    );

    // Round B: Simulate post-crash stale .tmp artifact and verify cleanup does not touch healthy slots.
    let stale_tmp = temp_path_for(&primary_path);
    fs::write(&stale_tmp, b"partial-crash-temp").expect("write stale tmp");
    let cleaned = cleanup_stale_temp_files(dir.path()).expect("cleanup stale tmp");
    assert_eq!(cleaned, vec![stale_tmp.clone()]);
    assert!(!stale_tmp.exists());
    assert_eq!(
        fs::read(&primary_path).expect("v4 intact after tmp cleanup"),
        healthy_v4_bytes
    );

    // Round C: Corrupt primary (truncation) -> auto self-heal rolls back to v3 (.bak) and quarantines corrupt primary.
    fs::write(&primary_path, &healthy_v4_bytes[..10]).expect("corrupt primary with truncation");
    let heal_v3 = mgr
        .load_slot_with_self_heal("campaign", &codec, true)
        .expect("self-heal from .bak");
    assert_eq!(heal_v3.event.action, SlotSelfHealAction::AutoHealedPrimary);
    assert_eq!(heal_v3.event.source, ReadSource::BackupFallback);
    assert_eq!(heal_v3.event.backup_generation, Some(1));
    assert_eq!(heal_v3.loaded.data, states[2]);
    assert_eq!(heal_v3.content_digest, reports[2].content_digest);
    assert_eq!(heal_v3.event.quarantined_files.len(), 1);
    assert_eq!(heal_v3.event.diagnostic_files.len(), 1);

    // Primary is now healed on disk and reads healthy directly.
    let post_heal_v3 = mgr
        .load_slot("campaign", &codec)
        .expect("primary healthy after v3 heal");
    assert_eq!(post_heal_v3.source, ReadSource::Primary);
    assert_eq!(post_heal_v3.loaded.data, states[2]);

    // Round D: Corrupt both primary (bit-flip) and .bak (bad magic) -> auto self-heal rolls back to v2 (.bak2).
    let mut flipped_primary = fs::read(&primary_path).expect("read healed primary");
    flipped_primary[ENVELOPE_FIXED_HEADER_LEN + 2] ^= 0x80;
    fs::write(&primary_path, &flipped_primary).expect("corrupt primary with bit flip");
    fs::write(&bak1_path, b"BAD!corrupted_bak1_header_00000000").expect("corrupt bak1");

    let heal_v2 = mgr
        .load_slot_with_self_heal("campaign", &codec, true)
        .expect("self-heal from .bak2");
    assert_eq!(heal_v2.event.action, SlotSelfHealAction::AutoHealedPrimary);
    assert_eq!(heal_v2.event.source, ReadSource::BackupFallback);
    assert_eq!(heal_v2.event.backup_generation, Some(2));
    assert_eq!(heal_v2.loaded.data, states[1]);
    assert_eq!(heal_v2.content_digest, reports[1].content_digest);
    assert_eq!(heal_v2.event.quarantined_files.len(), 2);
    assert_eq!(heal_v2.event.diagnostic_files.len(), 2);

    // Final check: untouched peer slot is byte-for-byte intact and all slots verify healthy.
    assert_eq!(
        fs::read(&untouched_path).expect("read untouched final"),
        untouched_bytes
    );
    let untouched_loaded = mgr
        .load_slot("untouched_slot", &codec)
        .expect("load untouched");
    assert_eq!(untouched_loaded.loaded.data, untouched_state);
    assert_eq!(
        untouched_loaded.content_digest,
        untouched_report.content_digest
    );

    let final_summary = mgr.verify_all_slots().expect("final verify_all_slots");
    assert!(final_summary.all_primary_healthy());
    assert!(
        final_summary
            .entries
            .iter()
            .all(|entry| entry.health == SlotHealth::Healthy)
    );
}
