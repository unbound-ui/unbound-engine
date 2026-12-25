//! Integration tests for deterministic asset streaming budget scheduling,
//! pinned reference-count protection, PIE zero-residual reset, and `.ubpk`
//! offline bundle integrity verification and cross-revision manifest diffing.

use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetError, AssetMeta, AssetServer, AssetStreamingScheduler, AssetUid, COOK_PACK_VERSION,
    CookOptions, ScanOptions, StreamingBudgetConfig, StreamingPriority, StreamingStepReport,
    StreamingTelemetry, UbpkEntryChangeKind, cook_directory, cook_directory_to_bytes,
    diff_ubpk_manifests, meta_path_for, verify_ubpk_bundle, verify_ubpk_bundle_file,
};

fn minimal_png_bytes(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    bytes.extend_from_slice(&13_u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes
}

fn minimal_wav_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes
}

fn minimal_glb_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"glTF");
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.extend_from_slice(&12_u32.to_le_bytes());
    bytes
}

fn write_meta_for(root: &Path, rel_path: &str) {
    let meta = AssetMeta::deterministic_for_path(rel_path);
    let text = meta.to_ron_pretty().expect("serialize meta");
    fs::write(meta_path_for(&root.join(rel_path)), text).expect("write meta");
}

fn rewrite_ubpk_manifest(archive: &[u8], transform: impl FnOnce(&str) -> String) -> Vec<u8> {
    let manifest_len = u64::from_le_bytes([
        archive[8],
        archive[9],
        archive[10],
        archive[11],
        archive[12],
        archive[13],
        archive[14],
        archive[15],
    ]) as usize;
    let manifest_end = 20 + manifest_len;
    let manifest_str =
        std::str::from_utf8(&archive[20..manifest_end]).expect("valid utf-8 manifest");
    let updated_manifest = transform(manifest_str);
    let updated_bytes = updated_manifest.as_bytes();
    let updated_crc = crc32fast::hash(updated_bytes);

    let mut rebuilt = Vec::with_capacity(20 + updated_bytes.len() + (archive.len() - manifest_end));
    rebuilt.extend_from_slice(&archive[0..8]);
    rebuilt.extend_from_slice(&(updated_bytes.len() as u64).to_le_bytes());
    rebuilt.extend_from_slice(&updated_crc.to_le_bytes());
    rebuilt.extend_from_slice(updated_bytes);
    rebuilt.extend_from_slice(&archive[manifest_end..]);
    rebuilt
}

fn priority_for_index(idx: usize) -> StreamingPriority {
    match idx % 5 {
        0 => StreamingPriority::Critical,
        1 => StreamingPriority::High,
        2 => StreamingPriority::Normal,
        3 => StreamingPriority::Low,
        _ => StreamingPriority::Background,
    }
}

fn run_1000_asset_churn_simulation(
    reverse_enqueue_order: bool,
) -> (Vec<StreamingStepReport>, StreamingTelemetry, [u8; 32]) {
    const ASSET_COUNT: usize = 1_000;
    const MAX_RESIDENT_BYTES: u64 = 128 * 1024;
    const MAX_BYTES_PER_STEP: u64 = 32 * 1024;
    const MAX_LOADS_PER_STEP: usize = 16;

    let mut scheduler = AssetStreamingScheduler::new(StreamingBudgetConfig::new(
        MAX_RESIDENT_BYTES,
        MAX_BYTES_PER_STEP,
        MAX_LOADS_PER_STEP,
    ));

    let assets: Vec<(AssetUid, u64)> = (0..ASSET_COUNT)
        .map(|i| {
            let uid = AssetUid::from_path(&format!("streaming/chunk_{i:04}.bin"));
            let byte_len = 512 + ((i as u64 * 257) % 3_584);
            (uid, byte_len)
        })
        .collect();

    // Pin a deterministic hot set of 8 core assets before stepping.
    for &(uid, _) in assets.iter().take(8) {
        scheduler.pin(uid);
    }

    let mut reports = Vec::new();
    let mut tick: u64 = 1;

    // Feed all 1,000 assets in batches of 25 across 40 waves.
    for wave in 0..40 {
        let base = wave * 25;
        let mut indices: Vec<usize> = (base..base + 25).collect();
        if reverse_enqueue_order {
            indices.reverse();
        }

        for idx in indices {
            let (uid, byte_len) = assets[idx];
            let prio = priority_for_index(idx);
            scheduler.enqueue(uid, prio, tick, byte_len);
        }

        // Touch several earlier resident assets to exercise deterministic LRU refresh.
        if wave > 0 {
            let touch_idx = (wave * 7) % base;
            let (touch_uid, _) = assets[touch_idx];
            let _ = scheduler.touch(touch_uid, tick);
        }

        // Temporarily pin and later unpin a rotating asset.
        if wave % 4 == 2 {
            let (pin_uid, _) = assets[base];
            scheduler.pin(pin_uid);
        } else if wave % 4 == 3 && wave >= 3 {
            let (unpin_uid, _) = assets[(wave - 1) * 25];
            scheduler.unpin(unpin_uid);
        }

        let report = scheduler.step(tick);
        assert!(
            report.resident_bytes_after <= MAX_RESIDENT_BYTES,
            "resident budget exceeded at tick {tick}: {} > {MAX_RESIDENT_BYTES}",
            report.resident_bytes_after
        );
        // Core pinned assets once loaded must never appear in evicted lists.
        for &(pinned_uid, _) in assets.iter().take(8) {
            assert!(
                !report.evicted.contains(&pinned_uid),
                "pinned asset {pinned_uid} must never be evicted"
            );
        }
        reports.push(report);
        tick += 1;
    }

    // Drain remaining pending requests in deterministic steps.
    while scheduler.pending_len() > 0 {
        let report = scheduler.step(tick);
        assert!(report.resident_bytes_after <= MAX_RESIDENT_BYTES);
        if report.loaded.is_empty() && report.rejected_oversized.is_empty() {
            break;
        }
        reports.push(report);
        tick += 1;
    }

    let telemetry = *scheduler.telemetry();
    let digest = scheduler.state_digest();
    (reports, telemetry, digest)
}

#[test]
fn streaming_1000_assets_churn_and_eviction_is_bit_deterministic() {
    let (reports_a, telemetry_a, digest_a) = run_1000_asset_churn_simulation(false);
    let (reports_b, telemetry_b, digest_b) = run_1000_asset_churn_simulation(true);

    assert_eq!(reports_a, reports_b);
    assert_eq!(telemetry_a, telemetry_b);
    assert_eq!(digest_a, digest_b);

    assert_eq!(telemetry_a.requests_enqueued, 1_000);
    assert_eq!(telemetry_a.loads_completed, 1_000);
    assert!(
        telemetry_a.evictions > 500,
        "expected heavy LRU churn across 1,000 assets, got {} evictions",
        telemetry_a.evictions
    );
    assert!(telemetry_a.bytes_evicted > 0);
    assert!(telemetry_a.peak_resident_bytes <= 128 * 1024);
}

#[test]
fn streaming_total_order_priority_tick_uid_dedup_and_oversized_rejection() {
    let mut scheduler = AssetStreamingScheduler::new(StreamingBudgetConfig::new(4_096, 0, 0));

    let uid_low_id = AssetUid::from_u128(10);
    let uid_high_id = AssetUid::from_u128(20);
    let uid_earlier_tick = AssetUid::from_u128(30);
    let uid_critical = AssetUid::from_u128(40);
    let uid_upgraded = AssetUid::from_u128(50);
    let uid_oversized = AssetUid::from_u128(60);

    // Enqueue in deliberately scrambled order.
    scheduler.enqueue(uid_high_id, StreamingPriority::Normal, 5, 256);
    scheduler.enqueue(uid_low_id, StreamingPriority::Normal, 5, 256);
    scheduler.enqueue(uid_earlier_tick, StreamingPriority::Normal, 3, 256);
    scheduler.enqueue(uid_critical, StreamingPriority::Critical, 99, 256);
    scheduler.enqueue(uid_upgraded, StreamingPriority::Background, 10, 256);
    // Deduplicate and upgrade `uid_upgraded` to High priority at tick 4.
    scheduler.enqueue(uid_upgraded, StreamingPriority::High, 4, 256);
    // Downgrade attempt must not demote an already higher-priority pending request.
    scheduler.enqueue(uid_upgraded, StreamingPriority::Low, 1, 256);
    // Oversized asset exceeding total resident budget must be cleanly rejected.
    scheduler.enqueue(uid_oversized, StreamingPriority::Critical, 1, 8_192);

    let step = scheduler.step(100);
    assert_eq!(step.rejected_oversized, vec![uid_oversized]);
    assert_eq!(
        step.loaded,
        vec![
            uid_critical,
            uid_upgraded,
            uid_earlier_tick,
            uid_low_id,
            uid_high_id,
        ]
    );
    assert_eq!(scheduler.telemetry().deduped_requests, 2);
    assert_eq!(scheduler.telemetry().rejected_oversized, 1);

    // Re-enqueuing an already resident asset records a cache hit and refreshes LRU tick.
    scheduler.enqueue(uid_low_id, StreamingPriority::Low, 120, 256);
    assert_eq!(scheduler.telemetry().cache_hits, 1);
    assert_eq!(
        scheduler.resident(uid_low_id).map(|r| r.last_used_tick),
        Some(120)
    );
}

#[test]
fn streaming_pinned_protection_and_pie_reset_leave_zero_residual() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");
    fs::write(src_dir.join("config/game.ron"), b"(title: \"pie\")").expect("write ron");
    write_meta_for(&src_dir, "config/game.ron");

    let mut server =
        AssetServer::from_dev_dir(&src_dir, ScanOptions::default()).expect("dev server");
    let budget = StreamingBudgetConfig::new(1_000, 0, 0);
    server.streaming_scheduler_mut().set_config(budget);
    let clean_digest = server.streaming_scheduler().state_digest();

    let pinned_a = AssetUid::from_u128(101);
    let pinned_b = AssetUid::from_u128(102);
    let unpinned_c = AssetUid::from_u128(103);
    let blocked_d = AssetUid::from_u128(104);

    // Nested ref-count pinning on `pinned_a` (count = 2) and single pin on `pinned_b`.
    assert_eq!(server.streaming_scheduler_mut().pin(pinned_a), 1);
    assert_eq!(server.streaming_scheduler_mut().pin(pinned_a), 2);
    assert_eq!(server.streaming_scheduler_mut().pin(pinned_b), 1);

    server
        .streaming_scheduler_mut()
        .enqueue(pinned_a, StreamingPriority::Critical, 1, 400);
    server
        .streaming_scheduler_mut()
        .enqueue(pinned_b, StreamingPriority::Critical, 1, 400);
    server
        .streaming_scheduler_mut()
        .enqueue(unpinned_c, StreamingPriority::Normal, 1, 200);

    let step1 = server.streaming_scheduler_mut().step(1);
    assert_eq!(step1.loaded, vec![pinned_a, pinned_b, unpinned_c]);
    assert_eq!(server.streaming_scheduler().resident_bytes(), 1_000);
    assert_eq!(server.streaming_scheduler().pinned_bytes(), 800);

    // Requesting 300 bytes cannot fit because only 200 bytes are evictable.
    server
        .streaming_scheduler_mut()
        .enqueue(blocked_d, StreamingPriority::High, 2, 300);
    let step2 = server.streaming_scheduler_mut().step(2);
    assert!(step2.loaded.is_empty());
    assert!(step2.evicted.is_empty());
    assert_eq!(step2.deferred_budget_exhausted, vec![blocked_d]);
    assert!(server.streaming_scheduler().is_resident(pinned_a));
    assert!(server.streaming_scheduler().is_resident(pinned_b));
    assert_eq!(
        server
            .streaming_scheduler()
            .telemetry()
            .eviction_blocked_by_pins,
        1
    );

    // Decrementing `pinned_a` once leaves count = 1 (still protected).
    assert_eq!(server.streaming_scheduler_mut().unpin(pinned_a), 1);
    let step3 = server.streaming_scheduler_mut().step(3);
    assert!(step3.loaded.is_empty());
    assert!(server.streaming_scheduler().is_resident(pinned_a));

    // Releasing the second pin on `pinned_a` makes it eligible for LRU eviction.
    assert_eq!(server.streaming_scheduler_mut().unpin(pinned_a), 0);
    let step4 = server.streaming_scheduler_mut().step(4);
    assert_eq!(step4.loaded, vec![blocked_d]);
    assert_eq!(step4.evicted, vec![pinned_a]);
    assert!(server.streaming_scheduler().is_resident(pinned_b));
    assert!(server.streaming_scheduler().is_resident(blocked_d));

    // Also enqueue a pending reload notification before PIE exit.
    server.notify_path_changed("config/game.ron", 50);
    assert_eq!(server.pending_reload_count(), 1);

    // PIE exit reset must wipe both hot-reload queue and streaming scheduler with zero residual.
    server.reset_for_pie();
    assert_eq!(server.pending_reload_count(), 0);
    assert_eq!(server.streaming_scheduler().resident_len(), 0);
    assert_eq!(server.streaming_scheduler().pending_len(), 0);
    assert_eq!(server.streaming_scheduler().resident_bytes(), 0);
    assert_eq!(server.streaming_scheduler().pinned_bytes(), 0);
    assert_eq!(server.streaming_scheduler().pin_count(pinned_b), 0);
    assert_eq!(
        *server.streaming_scheduler().telemetry(),
        StreamingTelemetry::default()
    );
    assert_eq!(server.streaming_scheduler().state_digest(), clean_digest);
}

#[test]
fn ubpk_verify_bundle_detects_magic_version_truncation_and_hash_tampering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");

    fs::write(
        src_dir.join("textures/albedo.png"),
        minimal_png_bytes(32, 32),
    )
    .expect("write png");
    fs::write(
        src_dir.join("config/settings.ron"),
        b"(quality: \"ultra\", fps: 60)",
    )
    .expect("write ron");
    write_meta_for(&src_dir, "textures/albedo.png");
    write_meta_for(&src_dir, "config/settings.ron");

    let pak_path = dir.path().join("dist/bundle.ubpk");
    let cook_report =
        cook_directory(&src_dir, &pak_path, CookOptions::default()).expect("cook bundle");
    let valid = fs::read(&pak_path).expect("read cooked bundle");

    // Baseline verification succeeds on both raw bytes and file path with deterministic RON.
    let report_mem = verify_ubpk_bundle(&valid).expect("verify bundle bytes");
    let report_file = verify_ubpk_bundle_file(&pak_path).expect("verify bundle file");
    assert_eq!(report_mem, report_file);
    assert_eq!(report_mem.version, COOK_PACK_VERSION);
    assert_eq!(report_mem.asset_count, 2);
    assert_eq!(report_mem.archive_blake3, cook_report.archive_blake3);
    assert_eq!(
        report_mem.to_deterministic_ron().expect("ron a"),
        report_file.to_deterministic_ron().expect("ron b")
    );

    // 1. Corrupt magic header.
    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(b"XXXX");
    assert!(matches!(
        verify_ubpk_bundle(&bad_magic),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    // 2. Unsupported archive header version.
    let mut bad_header_version = valid.clone();
    bad_header_version[4..8].copy_from_slice(&99_u32.to_le_bytes());
    assert!(matches!(
        verify_ubpk_bundle(&bad_header_version),
        Err(AssetError::UnsupportedSchemaVersion {
            kind: "cook-archive",
            expected: COOK_PACK_VERSION,
            found: 99,
        })
    ));

    // 3. Unsupported manifest internal version.
    let bad_manifest_version =
        rewrite_ubpk_manifest(&valid, |m| m.replacen("version:1", "version:7", 1));
    assert!(matches!(
        verify_ubpk_bundle(&bad_manifest_version),
        Err(AssetError::UnsupportedSchemaVersion {
            kind: "cook-manifest",
            expected: COOK_PACK_VERSION,
            found: 7,
        })
    ));

    // 4. Truncated header, truncated manifest, and truncated payload blob.
    assert!(matches!(
        verify_ubpk_bundle(&valid[..12]),
        Err(AssetError::InvalidCookArchive { .. })
    ));
    assert!(matches!(
        verify_ubpk_bundle(&valid[..32]),
        Err(AssetError::InvalidCookArchive { .. })
    ));
    assert!(matches!(
        verify_ubpk_bundle(&valid[..valid.len() - 3]),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    // 5. Trailing unreferenced garbage bytes appended to bundle.
    let mut trailing_garbage = valid.clone();
    trailing_garbage.extend_from_slice(b"EXTRA");
    assert!(matches!(
        verify_ubpk_bundle(&trailing_garbage),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    // 6. Tampered manifest byte (CRC32 mismatch).
    let mut tampered_manifest = valid.clone();
    tampered_manifest[25] ^= 0x01;
    assert!(matches!(
        verify_ubpk_bundle(&tampered_manifest),
        Err(AssetError::ChecksumMismatch { .. })
    ));

    // 7. Tampered payload byte (CRC32 mismatch).
    let mut tampered_payload = valid.clone();
    let last_idx = tampered_payload.len() - 1;
    tampered_payload[last_idx] ^= 0xff;
    assert!(matches!(
        verify_ubpk_bundle(&tampered_payload),
        Err(AssetError::ChecksumMismatch { .. })
    ));

    // 8. Tampered payload byte with forged matching CRC32: BLAKE3 must still catch tampering!
    let manifest_len = u64::from_le_bytes([
        valid[8], valid[9], valid[10], valid[11], valid[12], valid[13], valid[14], valid[15],
    ]) as usize;
    let manifest_end = 20 + manifest_len;
    let first_entry = &report_mem.entries[0];
    let payload_start = manifest_end + first_entry.offset as usize;
    let payload_end = payload_start + first_entry.byte_len as usize;

    let mut forged_crc_bundle = valid.clone();
    forged_crc_bundle[payload_start] ^= 0x55;
    let forged_crc = crc32fast::hash(&forged_crc_bundle[payload_start..payload_end]);
    let old_crc_token = format!("crc32:{}", first_entry.crc32);
    let new_crc_token = format!("crc32:{forged_crc}");
    let forged_bundle = rewrite_ubpk_manifest(&forged_crc_bundle, |m| {
        assert!(m.contains(&old_crc_token), "expected crc token in manifest");
        m.replacen(&old_crc_token, &new_crc_token, 1)
    });
    assert!(matches!(
        verify_ubpk_bundle(&forged_bundle),
        Err(AssetError::InvalidCookArchive { ref message })
            if message.contains("blake3 digest mismatch")
    ));
}

#[test]
fn ubpk_diff_manifests_cross_revision_classifies_all_changes_and_rejects_corrupt_inputs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("audio")).expect("mkdir audio");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");
    fs::create_dir_all(src_dir.join("meshes")).expect("mkdir meshes");

    fs::write(
        src_dir.join("textures/albedo.png"),
        minimal_png_bytes(64, 64),
    )
    .expect("write png");
    fs::write(src_dir.join("audio/hit.wav"), minimal_wav_bytes()).expect("write wav");
    fs::write(src_dir.join("config/balance.ron"), b"(hp: 100)").expect("write ron v1");
    write_meta_for(&src_dir, "textures/albedo.png");
    write_meta_for(&src_dir, "audio/hit.wav");
    write_meta_for(&src_dir, "config/balance.ron");

    let uid_unchanged = AssetUid::from_path("textures/albedo.png");
    let uid_removed = AssetUid::from_path("audio/hit.wav");
    let uid_modified = AssetUid::from_path("config/balance.ron");
    let uid_added = AssetUid::from_path("meshes/boss.glb");

    let v1_bytes = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook v1");

    // Self-diff is empty and all entries are Unchanged.
    let self_diff = diff_ubpk_manifests(&v1_bytes, &v1_bytes).expect("self diff");
    assert!(self_diff.is_empty());
    assert_eq!(self_diff.changed_count(), 0);
    assert_eq!(self_diff.unchanged.len(), 3);
    assert_eq!(
        self_diff.entry_status(uid_unchanged),
        Some(UbpkEntryChangeKind::Unchanged)
    );

    // Transition to v2: modify balance.ron, remove hit.wav, add boss.glb, keep albedo.png.
    fs::write(src_dir.join("config/balance.ron"), b"(hp: 250, armor: 15)").expect("write ron v2");
    fs::remove_file(src_dir.join("audio/hit.wav")).expect("remove wav");
    fs::remove_file(meta_path_for(&src_dir.join("audio/hit.wav"))).expect("remove wav meta");
    fs::write(src_dir.join("meshes/boss.glb"), minimal_glb_bytes()).expect("write glb");
    write_meta_for(&src_dir, "meshes/boss.glb");

    let v2_bytes = cook_directory_to_bytes(&src_dir, CookOptions::default()).expect("cook v2");

    let diff_a = diff_ubpk_manifests(&v1_bytes, &v2_bytes).expect("diff v1 -> v2 (a)");
    let diff_b = diff_ubpk_manifests(&v1_bytes, &v2_bytes).expect("diff v1 -> v2 (b)");
    assert_eq!(diff_a, diff_b);
    assert_eq!(
        diff_a.to_deterministic_ron().expect("diff ron a"),
        diff_b.to_deterministic_ron().expect("diff ron b")
    );

    assert_eq!(diff_a.added.len(), 1);
    assert_eq!(diff_a.removed.len(), 1);
    assert_eq!(diff_a.modified.len(), 1);
    assert_eq!(diff_a.unchanged.len(), 1);
    assert_eq!(diff_a.changed_count(), 3);

    assert_eq!(
        diff_a.entry_status(uid_added),
        Some(UbpkEntryChangeKind::Added)
    );
    assert_eq!(
        diff_a.entry_status(uid_removed),
        Some(UbpkEntryChangeKind::Removed)
    );
    assert_eq!(
        diff_a.entry_status(uid_modified),
        Some(UbpkEntryChangeKind::Modified)
    );
    assert_eq!(
        diff_a.entry_status(uid_unchanged),
        Some(UbpkEntryChangeKind::Unchanged)
    );
    assert_eq!(
        diff_a.entry_status(AssetUid::from_path("does/not/exist.bin")),
        None
    );

    // Rejects tampered or wrong-version bundles on either side of the diff.
    let mut bad_version_v2 = v2_bytes.clone();
    bad_version_v2[4..8].copy_from_slice(&42_u32.to_le_bytes());
    assert!(matches!(
        diff_ubpk_manifests(&v1_bytes, &bad_version_v2),
        Err(AssetError::UnsupportedSchemaVersion {
            kind: "cook-archive",
            expected: COOK_PACK_VERSION,
            found: 42,
        })
    ));

    let mut trailing_v1 = v1_bytes.clone();
    trailing_v1.push(0xde);
    assert!(matches!(
        diff_ubpk_manifests(&trailing_v1, &v2_bytes),
        Err(AssetError::InvalidCookArchive { .. })
    ));
}
