use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    AssetConflictKind, AssetError, AssetMeta, AssetServer, AssetStreamingScheduler, AssetUid,
    BudgetAdmitOutcome, COOK_PACK_VERSION, CookOptions, EnqueueOutcome, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD, MemoryBudgetManager, MemoryMount, MountLayerTier,
    PriorityStreamingQueue, ReloadDebounceQueue, SLANG_SHADER_EXTENSION, ScanOptions,
    StreamingBudgetConfig, StreamingPriority, StreamingStepReport, StreamingTelemetry,
    UbpkEntryChangeKind, VirtualMountStack, cook_directory, cook_directory_to_bytes,
    diff_ubpk_manifests, is_slang_shader_path, meta_path_for, verify_ubpk_bundle,
    verify_ubpk_bundle_file,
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

    for &(uid, _) in assets.iter().take(8) {
        scheduler.pin(uid);
    }

    let mut reports = Vec::new();
    let mut tick: u64 = 1;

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

        if wave > 0 {
            let touch_idx = (wave * 7) % base;
            let (touch_uid, _) = assets[touch_idx];
            let _ = scheduler.touch(touch_uid, tick);
        }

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
        for &(pinned_uid, _) in assets.iter().take(8) {
            assert!(
                !report.evicted.contains(&pinned_uid),
                "pinned asset {pinned_uid} must never be evicted"
            );
        }
        reports.push(report);
        tick += 1;
    }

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

    scheduler.enqueue(uid_high_id, StreamingPriority::Normal, 5, 256);
    scheduler.enqueue(uid_low_id, StreamingPriority::Normal, 5, 256);
    scheduler.enqueue(uid_earlier_tick, StreamingPriority::Normal, 3, 256);
    scheduler.enqueue(uid_critical, StreamingPriority::Critical, 99, 256);
    scheduler.enqueue(uid_upgraded, StreamingPriority::Background, 10, 256);
    scheduler.enqueue(uid_upgraded, StreamingPriority::High, 4, 256);
    scheduler.enqueue(uid_upgraded, StreamingPriority::Low, 1, 256);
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

    assert_eq!(server.streaming_scheduler_mut().unpin(pinned_a), 1);
    let step3 = server.streaming_scheduler_mut().step(3);
    assert!(step3.loaded.is_empty());
    assert!(server.streaming_scheduler().is_resident(pinned_a));

    assert_eq!(server.streaming_scheduler_mut().unpin(pinned_a), 0);
    let step4 = server.streaming_scheduler_mut().step(4);
    assert_eq!(step4.loaded, vec![blocked_d]);
    assert_eq!(step4.evicted, vec![pinned_a]);
    assert!(server.streaming_scheduler().is_resident(pinned_b));
    assert!(server.streaming_scheduler().is_resident(blocked_d));

    server.notify_path_changed("config/game.ron", 50);
    assert_eq!(server.pending_reload_count(), 1);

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

    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(b"XXXX");
    assert!(matches!(
        verify_ubpk_bundle(&bad_magic),
        Err(AssetError::InvalidCookArchive { .. })
    ));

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

    let mut trailing_garbage = valid.clone();
    trailing_garbage.extend_from_slice(b"EXTRA");
    assert!(matches!(
        verify_ubpk_bundle(&trailing_garbage),
        Err(AssetError::InvalidCookArchive { .. })
    ));

    let mut tampered_manifest = valid.clone();
    tampered_manifest[25] ^= 0x01;
    assert!(matches!(
        verify_ubpk_bundle(&tampered_manifest),
        Err(AssetError::ChecksumMismatch { .. })
    ));

    let mut tampered_payload = valid.clone();
    let last_idx = tampered_payload.len() - 1;
    tampered_payload[last_idx] ^= 0xff;
    assert!(matches!(
        verify_ubpk_bundle(&tampered_payload),
        Err(AssetError::ChecksumMismatch { .. })
    ));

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

    let self_diff = diff_ubpk_manifests(&v1_bytes, &v1_bytes).expect("self diff");
    assert!(self_diff.is_empty());
    assert_eq!(self_diff.changed_count(), 0);
    assert_eq!(self_diff.unchanged.len(), 3);
    assert_eq!(
        self_diff.entry_status(uid_unchanged),
        Some(UbpkEntryChangeKind::Unchanged)
    );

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

#[test]
fn e5_vfs_base_dlc_mod_three_tier_override_conflict_report_and_clean_unmount_fallback() {
    let mut base = MemoryMount::new();
    base.insert("config/rules.ron", b"base-rules".to_vec())
        .expect("base rules");
    base.insert("shaders/pbr_main.slang", b"base-slang-v1".to_vec())
        .expect("base slang");
    base.insert("textures/ui/title.png", b"base-title".to_vec())
        .expect("base title");

    let mut dlc = MemoryMount::new();
    dlc.insert("config/rules.ron", b"dlc-rules".to_vec())
        .expect("dlc rules");
    dlc.insert("textures/ui/title.png", b"dlc-title".to_vec())
        .expect("dlc title");
    dlc.insert("dlc/campaign.scene.ron", b"dlc-campaign".to_vec())
        .expect("dlc campaign");

    let mut mod_a = MemoryMount::new();
    mod_a
        .insert("config/rules.ron", b"mod-a-rules".to_vec())
        .expect("mod a rules");
    mod_a
        .insert("shaders/pbr_main.slang", b"mod-a-slang".to_vec())
        .expect("mod a slang");

    let mut mod_b = MemoryMount::new();
    mod_b
        .insert("config/rules.ron", b"mod-b-rules".to_vec())
        .expect("mod b rules");
    mod_b
        .insert("mods/mod_b/extra.ron", b"mod-b-extra".to_vec())
        .expect("mod b extra");

    let mut mod_tie = MemoryMount::new();
    mod_tie
        .insert("config/rules.ron", b"mod-tie-rules".to_vec())
        .expect("mod tie rules");

    let mut base_only_ref = VirtualMountStack::new();
    base_only_ref
        .mount_memory_tier("base", MountLayerTier::Base, base.clone())
        .expect("ref base");
    let base_only_hash = base_only_ref.snapshot_blake3().expect("base hash");

    let mut base_dlc_ref = VirtualMountStack::new();
    base_dlc_ref
        .mount_memory_tier("base", MountLayerTier::Base, base.clone())
        .expect("ref base");
    base_dlc_ref
        .mount_memory_tier("dlc_01", MountLayerTier::Dlc(10), dlc.clone())
        .expect("ref dlc");
    let base_dlc_hash = base_dlc_ref.snapshot_blake3().expect("base+dlc hash");

    let mut stack = VirtualMountStack::new();
    stack
        .mount_memory_tier("mod_tie", MountLayerTier::Mod(20), mod_tie)
        .expect("mount mod_tie");
    stack
        .mount_memory_tier("dlc_01", MountLayerTier::Dlc(10), dlc)
        .expect("mount dlc");
    stack
        .mount_memory_tier("mod_a", MountLayerTier::Mod(5), mod_a)
        .expect("mount mod_a");
    stack
        .mount_memory_tier("base", MountLayerTier::Base, base)
        .expect("mount base");
    stack
        .mount_memory_tier("mod_b", MountLayerTier::Mod(20), mod_b)
        .expect("mount mod_b");

    assert_eq!(MOUNT_PRIORITY_BASE, 0);
    assert_eq!(MOUNT_PRIORITY_DLC, 50);
    assert_eq!(MOUNT_PRIORITY_MOD, 100);
    assert_eq!(stack.mount_tier_of("base"), Some(MountLayerTier::Base));
    assert_eq!(stack.mount_tier_of("dlc_01"), Some(MountLayerTier::Dlc(10)));
    assert_eq!(stack.mount_tier_of("mod_b"), Some(MountLayerTier::Mod(20)));

    let resolved_rules = stack.read_resolved("config/rules.ron").expect("rules");
    assert_eq!(resolved_rules.mount_id, "mod_tie");
    assert_eq!(resolved_rules.bytes, b"mod-tie-rules");

    let resolved_slang = stack
        .read_resolved("shaders/pbr_main.slang")
        .expect("slang");
    assert_eq!(resolved_slang.mount_id, "mod_a");
    assert_eq!(resolved_slang.bytes, b"mod-a-slang");
    assert!(is_slang_shader_path(&resolved_slang.path));
    assert_eq!(SLANG_SHADER_EXTENSION, "slang");

    let mut reload_queue = ReloadDebounceQueue::new(0);
    reload_queue.enqueue(&resolved_slang.path, 1);
    reload_queue.enqueue("config/rules.ron", 1);
    let partitioned = reload_queue.drain_ready_partitioned(1);
    assert_eq!(partitioned.slang_paths.len(), 1);
    assert_eq!(
        partitioned.asset_paths,
        vec![String::from("config/rules.ron")]
    );

    let chain = stack
        .resolve_layer_chain("config/rules.ron")
        .expect("layer chain");
    let chain_ids: Vec<&str> = chain.iter().map(|o| o.mount_id.as_str()).collect();
    assert_eq!(
        chain_ids,
        vec!["mod_tie", "mod_b", "mod_a", "dlc_01", "base"]
    );

    let report = stack.detect_conflicts();
    assert_eq!(report.conflicts.len(), 3);
    assert_eq!(report.same_priority_conflict_count, 1);
    assert_eq!(report.mod_override_count, 2);
    assert_eq!(report.mod_vs_mod_conflict_count, 1);
    assert!(report.has_same_priority_conflicts());
    assert!(
        report
            .to_deterministic_ron()
            .expect("ron")
            .contains("config/rules.ron")
    );

    let rules_conflict = report
        .conflicts_for_path("config/rules.ron")
        .expect("rules conflict");
    assert_eq!(
        rules_conflict.kind,
        AssetConflictKind::SamePriorityModConflict
    );
    assert_eq!(
        rules_conflict.same_priority_contenders,
        vec![String::from("mod_tie"), String::from("mod_b")]
    );

    let slang_conflict = report
        .conflicts_for_path("shaders/pbr_main.slang")
        .expect("slang conflict");
    assert_eq!(slang_conflict.kind, AssetConflictKind::ModOverridesBase);

    let title_conflict = report
        .conflicts_for_path("textures/ui/title.png")
        .expect("title conflict");
    assert_eq!(title_conflict.kind, AssetConflictKind::DlcOverridesBase);

    let mod_only_report = stack.detect_mod_conflicts();
    assert_eq!(mod_only_report.conflicts.len(), 2);
    assert!(
        mod_only_report
            .conflicts_for_path("textures/ui/title.png")
            .is_none()
    );

    assert!(stack.unmount("mod_tie").is_some());
    assert!(stack.unmount("mod_b").is_some());
    assert!(!stack.contains("mods/mod_b/extra.ron").expect("contains"));
    assert_eq!(
        stack
            .read_resolved("config/rules.ron")
            .expect("mod_a")
            .mount_id,
        "mod_a"
    );

    assert!(stack.unmount("mod_a").is_some());
    assert_eq!(
        stack.read_resolved("config/rules.ron").expect("dlc").bytes,
        b"dlc-rules"
    );
    assert_eq!(
        stack
            .read_resolved("shaders/pbr_main.slang")
            .expect("base slang")
            .bytes,
        b"base-slang-v1"
    );
    assert_eq!(
        stack.snapshot_blake3().expect("after mod unmount"),
        base_dlc_hash
    );

    assert!(stack.unmount("dlc_01").is_some());
    assert!(
        !stack
            .contains("dlc/campaign.scene.ron")
            .expect("dlc removed")
    );
    assert_eq!(
        stack.read_resolved("config/rules.ron").expect("base").bytes,
        b"base-rules"
    );
    assert!(stack.detect_conflicts().is_empty());
    assert_eq!(
        stack.snapshot_blake3().expect("after dlc unmount"),
        base_only_hash
    );
}

#[test]
fn e5_memory_budget_lru_eviction_pin_protection_and_telemetry() {
    let mut budget = MemoryBudgetManager::new(1_024);
    let pinned_core = AssetUid::from_path("shaders/core.slang");
    let tex_a = AssetUid::from_path("textures/a.png");
    let tex_b = AssetUid::from_path("textures/b.png");
    let tex_c = AssetUid::from_path("textures/c.png");
    let huge = AssetUid::from_path("meshes/huge.glb");

    assert_eq!(budget.pin(pinned_core), 1);
    assert_eq!(
        budget.try_admit(pinned_core, 512, 1),
        BudgetAdmitOutcome::Admitted {
            evicted: Vec::new(),
            bytes_evicted: 0,
        }
    );
    assert_eq!(
        budget.try_admit(tex_a, 256, 2),
        BudgetAdmitOutcome::Admitted {
            evicted: Vec::new(),
            bytes_evicted: 0,
        }
    );
    assert_eq!(
        budget.try_admit(tex_b, 256, 3),
        BudgetAdmitOutcome::Admitted {
            evicted: Vec::new(),
            bytes_evicted: 0,
        }
    );

    assert_eq!(
        budget.try_admit(huge, 2_048, 4),
        BudgetAdmitOutcome::Oversized
    );
    assert!(budget.touch(tex_a, 5));
    assert_eq!(budget.eviction_order(), vec![tex_b, tex_a]);

    assert_eq!(
        budget.try_admit(tex_c, 300, 6),
        BudgetAdmitOutcome::Admitted {
            evicted: vec![tex_b, tex_a],
            bytes_evicted: 512,
        }
    );
    assert!(budget.is_resident(pinned_core));
    assert!(budget.is_resident(tex_c));
    assert!(!budget.is_resident(tex_a));
    assert!(!budget.is_resident(tex_b));

    assert_eq!(budget.pin(tex_c), 1);
    let blocked = AssetUid::from_path("textures/blocked.png");
    assert!(!budget.can_accommodate(300));
    assert_eq!(
        budget.try_admit(blocked, 300, 7),
        BudgetAdmitOutcome::BlockedByPins
    );
    assert_eq!(budget.eviction_blocked_by_pins(), 1);

    let snap = budget.snapshot();
    assert_eq!(snap.resident_bytes, 812);
    assert_eq!(snap.pinned_bytes, 812);
    assert_eq!(snap.evictable_bytes, 0);
    assert_eq!(snap.available_bytes, 212);
    assert_eq!(snap.pinned_count, 2);
    assert_eq!(snap.unpinned_count, 0);

    assert_eq!(budget.unpin(tex_c), 0);
    assert!(budget.can_accommodate(300));
    assert_eq!(
        budget.try_admit(blocked, 300, 8),
        BudgetAdmitOutcome::Admitted {
            evicted: vec![tex_c],
            bytes_evicted: 300,
        }
    );
    assert_eq!(budget.evictions(), 3);
    assert_eq!(budget.bytes_evicted(), 812);
}

#[test]
fn e5_priority_streaming_queue_and_scheduler_deterministic_dequeue_order() {
    let mut queue = PriorityStreamingQueue::new();
    let crit_late = AssetUid::from_u128(100);
    let crit_early = AssetUid::from_u128(200);
    let high_a = AssetUid::from_u128(300);
    let normal_a = AssetUid::from_u128(400);
    let bg_a = AssetUid::from_u128(500);

    assert_eq!(
        queue.enqueue(bg_a, StreamingPriority::Background, 1, 128),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        queue.enqueue(normal_a, StreamingPriority::Normal, 2, 128),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        queue.enqueue(high_a, StreamingPriority::High, 3, 128),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        queue.enqueue(crit_late, StreamingPriority::Critical, 5, 128),
        EnqueueOutcome::Enqueued
    );
    assert_eq!(
        queue.enqueue(crit_early, StreamingPriority::Critical, 4, 128),
        EnqueueOutcome::Enqueued
    );

    let batch1 = queue.pop_batch_within_budget(2, 512);
    assert_eq!(
        batch1.iter().map(|r| r.uid).collect::<Vec<_>>(),
        vec![crit_early, crit_late]
    );

    let batch2 = queue.pop_batch_within_budget(10, 200);
    assert_eq!(
        batch2.iter().map(|r| r.uid).collect::<Vec<_>>(),
        vec![high_a]
    );

    let batch3 = queue.pop_batch_within_budget(10, 512);
    assert_eq!(
        batch3.iter().map(|r| r.uid).collect::<Vec<_>>(),
        vec![normal_a, bg_a]
    );
    assert!(queue.is_empty());

    let mut scheduler = AssetStreamingScheduler::new(StreamingBudgetConfig::new(512, 256, 2));
    scheduler.enqueue(bg_a, StreamingPriority::Background, 1, 128);
    scheduler.enqueue(normal_a, StreamingPriority::Normal, 1, 128);
    scheduler.enqueue(high_a, StreamingPriority::High, 1, 128);
    scheduler.enqueue(crit_early, StreamingPriority::Critical, 1, 128);

    assert_eq!(
        scheduler.peek_next_request().map(|r| r.uid),
        Some(crit_early)
    );
    let step1 = scheduler.step(10);
    assert_eq!(step1.loaded, vec![crit_early, high_a]);
    assert_eq!(scheduler.residency_snapshot().resident_bytes, 256);
    assert_eq!(scheduler.residency_snapshot().utilization_bps, 5_000);

    let step2 = scheduler.step(11);
    assert_eq!(step2.loaded, vec![normal_a, bg_a]);
    assert_eq!(scheduler.residency_snapshot().resident_bytes, 512);
    assert_eq!(scheduler.residency_snapshot().utilization_bps, 10_000);
    assert_eq!(scheduler.peek_lru_eviction_candidate(), Some(crit_early));
}
