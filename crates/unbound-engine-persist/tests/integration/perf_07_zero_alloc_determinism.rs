use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use unbound_engine_persist::{
    CellCoord, ChecksumKind, DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PAYLOAD_BYTES, PayloadEncoding,
    PersistError, SaveCodec, SceneStreamingController, SlotPreview, StreamingAnchor,
    StreamingBudgetPolicy, StreamingCellDescriptor, StreamingCellId, StreamingCellState,
    StreamingError, StreamingPlanStep, StreamingRegionId, compute_content_digest,
    compute_content_digest_hex, decode_envelope_borrowed, decode_envelope_with_limit,
    decode_payload, encode_envelope, encode_envelope_into, encode_envelope_with_payload_into,
    encode_payload, encode_payload_into, to_canonical_ron, validate_payload_structure,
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

pub(crate) fn measure_allocs<F: FnOnce()>(f: F) -> (usize, usize) {
    ALLOC_COUNT.with(|c| c.set(0));
    ALLOC_BYTES.with(|b| b.set(0));
    COUNTING_ENABLED.with(|e| e.set(true));
    f();
    COUNTING_ENABLED.with(|e| e.set(false));
    (ALLOC_COUNT.with(Cell::get), ALLOC_BYTES.with(Cell::get))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PerfSnapshotPayload {
    tick: u64,
    zone: String,
    neg_zero_f32: f32,
    neg_zero_f64: f64,
    coords: Vec<(f32, f32, f32)>,
    counters: BTreeMap<String, i64>,
}

fn sample_payload() -> PerfSnapshotPayload {
    let mut counters = BTreeMap::new();
    counters.insert(String::from("gold"), 4200);
    counters.insert(String::from("hp"), 100);
    counters.insert(String::from("mana"), 75);
    PerfSnapshotPayload {
        tick: 12_345,
        zone: String::from("citadel_east"),
        neg_zero_f32: -0.0_f32,
        neg_zero_f64: -0.0_f64,
        coords: vec![(1.0, -0.0, 2.5), (-3.25, 4.0, 0.0)],
        counters,
    }
}

fn sample_preview() -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("chapter"), String::from("3"));
    tags.insert(String::from("mode"), String::from("hardcore"));
    SlotPreview {
        label: String::from("Citadel Gate"),
        playtime_ticks: 98_765,
        saved_epoch_secs: 1_760_000_000,
        tags,
    }
}

#[test]
fn envelope_into_and_borrowed_decode_are_bit_identical_across_all_modes() {
    let payload = sample_payload();
    let preview = sample_preview();

    for encoding in [PayloadEncoding::MsgPackNamed, PayloadEncoding::Ron] {
        let mut payload_into_buf = vec![0xAA_u8; 37];
        encode_payload_into(&payload, encoding, &mut payload_into_buf)
            .expect("encode_payload_into should succeed");
        let payload_alloc = encode_payload(&payload, encoding).expect("encode_payload");
        assert_eq!(payload_into_buf, payload_alloc);

        for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
            let baseline = encode_envelope(7, encoding, checksum, &preview, &payload_alloc)
                .expect("encode_envelope");

            let mut reuse_buf = vec![0xFF_u8; 19];
            encode_envelope_into(
                7,
                encoding,
                checksum,
                &preview,
                &payload_alloc,
                &mut reuse_buf,
            )
            .expect("encode_envelope_into");
            assert_eq!(reuse_buf, baseline);

            let mut fused_buf = vec![0x55_u8; 29];
            encode_envelope_with_payload_into(
                7,
                encoding,
                checksum,
                &preview,
                &payload,
                &mut fused_buf,
            )
            .expect("encode_envelope_with_payload_into");
            assert_eq!(fused_buf, baseline);
            assert_eq!(
                compute_content_digest(&fused_buf),
                compute_content_digest(&baseline)
            );

            let (hdr_owned, slice_owned) =
                decode_envelope_with_limit(&baseline, DEFAULT_MAX_PAYLOAD_BYTES)
                    .expect("decode_envelope_with_limit");
            let (hdr_borrowed, slice_borrowed) =
                decode_envelope_borrowed(&baseline, DEFAULT_MAX_PAYLOAD_BYTES)
                    .expect("decode_envelope_borrowed");
            assert_eq!(hdr_borrowed, hdr_owned);
            assert_eq!(slice_borrowed, slice_owned.as_slice());

            let decoded: PerfSnapshotPayload =
                decode_payload(slice_borrowed, encoding).expect("decode_payload");
            assert_eq!(decoded.tick, payload.tick);
            assert_eq!(decoded.zone, payload.zone);
            if encoding == PayloadEncoding::MsgPackNamed {
                assert_eq!(decoded.neg_zero_f32.to_bits(), 0.0_f32.to_bits());
                assert_eq!(decoded.neg_zero_f64.to_bits(), 0.0_f64.to_bits());
            }
        }
    }
}

#[test]
fn save_codec_fast_path_preserves_determinism_and_registry_guards() {
    let codec: SaveCodec<PerfSnapshotPayload> =
        SaveCodec::new(4, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);
    let payload = sample_payload();
    let preview = sample_preview();

    let encoded_alloc = codec.encode(&payload, &preview).expect("codec.encode");
    let mut encoded_reused = vec![0xCC_u8; 64];
    codec
        .encode_into(&payload, &preview, &mut encoded_reused)
        .expect("codec.encode_into");
    assert_eq!(encoded_reused, encoded_alloc);

    let loaded = codec.decode(&encoded_reused).expect("codec.decode");
    let (loaded_with_report, report) = codec
        .decode_with_report(&encoded_reused)
        .expect("codec.decode_with_report");
    assert_eq!(loaded, loaded_with_report);
    assert_eq!(loaded.migrated_from, None);
    assert_eq!(report.version_path, vec![4]);
    assert!(report.steps.is_empty());
    assert_eq!(report.initial_digest, report.final_digest);

    let digest = codec
        .verify_deterministic_roundtrip(&payload, &preview)
        .expect("deterministic roundtrip");
    assert_eq!(digest, compute_content_digest(&encoded_alloc));

    // Guard: duplicate migration registration must still fail even on same-version decode.
    let mut bad_codec: SaveCodec<PerfSnapshotPayload> =
        SaveCodec::new(4, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);
    bad_codec
        .migrations_mut()
        .register_raw(1, |_enc, bytes| Ok(bytes.to_vec()));
    bad_codec
        .migrations_mut()
        .register_raw(1, |_enc, bytes| Ok(bytes.to_vec()));
    let err = bad_codec.decode(&encoded_alloc);
    assert!(matches!(
        err,
        Err(PersistError::DuplicateMigration { from: 1 })
    ));
}

#[test]
fn envelope_hot_paths_avoid_redundant_heap_allocations() {
    let mut payload = sample_payload();
    payload.neg_zero_f32 = 0.0_f32;
    payload.neg_zero_f64 = 0.0_f64;
    payload.coords = vec![(1.0, 0.0, 2.5), (-3.25, 4.0, 0.0)];
    let preview = sample_preview();
    let mut envelope_buf = Vec::with_capacity(4096);

    // Warm up once
    encode_envelope_with_payload_into(
        3,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
        &preview,
        &payload,
        &mut envelope_buf,
    )
    .expect("warmup encode");

    // 1. Fused MsgPack + Blake3 encode into pre-allocated buffer: 0 heap allocations.
    let (allocs, _bytes) = measure_allocs(|| {
        encode_envelope_with_payload_into(
            3,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
            &preview,
            &payload,
            &mut envelope_buf,
        )
        .expect("steady encode");
    });
    assert_eq!(
        allocs, 0,
        "encode_envelope_with_payload_into (MsgPackNamed) should allocate 0 times when reusing buffer"
    );

    // 2. Borrowed payload validation (MsgPackNamed & RON): 0 heap allocations.
    let (_, mp_payload) =
        decode_envelope_borrowed(&envelope_buf, DEFAULT_MAX_PAYLOAD_BYTES).expect("borrowed mp");
    let (mp_val_allocs, _) = measure_allocs(|| {
        validate_payload_structure(
            mp_payload,
            PayloadEncoding::MsgPackNamed,
            DEFAULT_MAX_NESTING_DEPTH,
        )
        .expect("validate mp");
    });
    assert_eq!(
        mp_val_allocs, 0,
        "validate_payload_structure (MsgPackNamed) should perform 0 heap allocations"
    );

    let ron_payload = encode_payload(&payload, PayloadEncoding::Ron).expect("encode ron");
    let (ron_val_allocs, _) = measure_allocs(|| {
        validate_payload_structure(
            &ron_payload,
            PayloadEncoding::Ron,
            DEFAULT_MAX_NESTING_DEPTH,
        )
        .expect("validate ron");
    });
    assert_eq!(
        ron_val_allocs, 0,
        "validate_payload_structure (Ron) should perform 0 heap allocations"
    );

    // 3. Borrowed decode of a large 64 KiB payload must not copy the 64 KiB payload.
    let large_payload = vec![0x42_u8; 64 * 1024];
    let empty_preview = SlotPreview::default();
    let large_envelope = encode_envelope(
        1,
        PayloadEncoding::MsgPackNamed,
        ChecksumKind::Blake3,
        &empty_preview,
        &large_payload,
    )
    .expect("encode large envelope");
    let (decode_allocs, decode_bytes) = measure_allocs(|| {
        let (_hdr, borrowed) = decode_envelope_borrowed(&large_envelope, DEFAULT_MAX_PAYLOAD_BYTES)
            .expect("borrowed decode");
        assert_eq!(borrowed.len(), large_payload.len());
    });
    assert_eq!(
        decode_allocs, 0,
        "decode_envelope_borrowed with empty SlotPreview should perform 0 heap allocations"
    );
    assert_eq!(decode_bytes, 0);
}

#[test]
fn canonical_ron_single_hash_matches_content_digest_hex() {
    let payload = sample_payload();
    let doc = to_canonical_ron(&payload).expect("to_canonical_ron");
    assert_eq!(doc.digest, compute_content_digest(doc.as_bytes()));
    assert_eq!(doc.digest_hex, compute_content_digest_hex(doc.as_bytes()));
}

fn build_streaming_controller() -> SceneStreamingController {
    let policy = StreamingBudgetPolicy {
        load_radius: 1,
        unload_radius: 2,
        max_concurrent_loads: 4,
        max_concurrent_unloads: 4,
        max_active_cells: 16,
    };
    let mut ctrl = SceneStreamingController::new(policy);

    let region = StreamingRegionId::new("overworld").expect("region");
    let base_id = StreamingCellId::new("cell_0_0").expect("base");
    let east_id = StreamingCellId::new("cell_1_0").expect("east");
    let far_id = StreamingCellId::new("cell_5_0").expect("far");

    ctrl.register_cell(StreamingCellDescriptor {
        cell_id: base_id.clone(),
        region_id: region.clone(),
        coord: CellCoord::new(0, 0, 0),
        scene_asset_path: String::from("scenes/cell_0_0.scene.ron"),
        dependencies: BTreeSet::new(),
        priority_bias: 10,
        pinned: false,
    })
    .expect("register base");

    ctrl.register_cell(StreamingCellDescriptor {
        cell_id: east_id,
        region_id: region.clone(),
        coord: CellCoord::new(1, 0, 0),
        scene_asset_path: String::from("scenes/cell_1_0.scene.ron"),
        dependencies: BTreeSet::from([base_id]),
        priority_bias: 5,
        pinned: false,
    })
    .expect("register east");

    ctrl.register_cell(StreamingCellDescriptor {
        cell_id: far_id,
        region_id: region,
        coord: CellCoord::new(5, 0, 0),
        scene_asset_path: String::from("scenes/cell_5_0.scene.ron"),
        dependencies: BTreeSet::new(),
        priority_bias: 0,
        pinned: false,
    })
    .expect("register far");

    ctrl.upsert_anchor(StreamingAnchor {
        anchor_id: String::from("player"),
        coord: CellCoord::new(0, 0, 0),
        radius_override: None,
    })
    .expect("anchor");

    ctrl
}

#[test]
fn scene_streaming_steady_state_is_zero_alloc_and_deterministic() {
    let mut ctrl_a = build_streaming_controller();
    let mut ctrl_b = build_streaming_controller();

    let mut steps_a = Vec::with_capacity(8);
    let mut steps_b = Vec::with_capacity(8);

    // Drive both controllers to steady active state
    for _ in 0..4 {
        ctrl_a
            .evaluate_streaming_tick_into(&mut steps_a)
            .expect("tick a");
        ctrl_b
            .evaluate_streaming_tick_into(&mut steps_b)
            .expect("tick b");
        assert_eq!(steps_a, steps_b);

        for step in &steps_a {
            match step {
                StreamingPlanStep::BeginLoad(id) => {
                    ctrl_a.notify_load_succeeded(id).expect("load a");
                    ctrl_b.notify_load_succeeded(id).expect("load b");
                }
                StreamingPlanStep::BeginActivate(id) => {
                    ctrl_a.notify_activate_succeeded(id).expect("activate a");
                    ctrl_b.notify_activate_succeeded(id).expect("activate b");
                }
                StreamingPlanStep::BeginDeactivate(id) => {
                    ctrl_a.notify_deactivate_succeeded(id).expect("deact a");
                    ctrl_b.notify_deactivate_succeeded(id).expect("deact b");
                }
                StreamingPlanStep::BeginUnload(id) => {
                    ctrl_a.notify_unload_succeeded(id).expect("unload a");
                    ctrl_b.notify_unload_succeeded(id).expect("unload b");
                }
            }
        }
    }

    assert_eq!(
        ctrl_a.cell_state(&StreamingCellId::new("cell_0_0").expect("id")),
        Some(StreamingCellState::Active)
    );
    assert_eq!(
        ctrl_a.cell_state(&StreamingCellId::new("cell_1_0").expect("id")),
        Some(StreamingCellState::Active)
    );
    assert_eq!(
        ctrl_a.state_digest().expect("digest a"),
        ctrl_b.state_digest().expect("digest b")
    );

    // Steady-state ticks with no transitions must perform 0 heap allocations.
    let (steady_allocs, steady_bytes) = measure_allocs(|| {
        for _ in 0..10 {
            ctrl_a
                .evaluate_streaming_tick_into(&mut steps_a)
                .expect("steady tick");
            assert!(steps_a.is_empty());
        }
    });
    assert_eq!(
        steady_allocs, 0,
        "steady-state evaluate_streaming_tick_into should perform 0 heap allocations"
    );
    assert_eq!(steady_bytes, 0);

    // Registering a new cell with a missing dependency must invalidate deps_dirty and fail.
    ctrl_a
        .register_cell(StreamingCellDescriptor {
            cell_id: StreamingCellId::new("cell_bad").expect("bad"),
            region_id: StreamingRegionId::new("overworld").expect("reg"),
            coord: CellCoord::new(0, 1, 0),
            scene_asset_path: String::from("scenes/bad.scene.ron"),
            dependencies: BTreeSet::from([StreamingCellId::new("cell_missing").expect("missing")]),
            priority_bias: 0,
            pinned: false,
        })
        .expect("register bad cell");

    let err = ctrl_a.evaluate_streaming_tick_into(&mut steps_a);
    assert!(matches!(err, Err(StreamingError::MissingDependency { .. })));
}
