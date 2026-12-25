//! Wave-5 持久化子系统无头集成测试：
//! 1. `AutosaveRing` 容量 0/1/极小值边界、代次（generation）全序、数位跨越与 `u64::MAX` 饱和回绕守卫；
//! 2. 多故障注入自动恢复（截断、零字节、确定性位翻转、魔数/校验和不匹配 `.bak` 回退、残留 `.tmp` 清理、双损坏结构化错误）；
//! 3. 60 轮连续自动存档循环覆写与双跑逐字节 `BLAKE3` 哈希一致性验证。
//!
//! 100% 纯 CPU 无头确定性测试：严禁使用 `HashMap`/`HashSet`/`Instant::now`/`SystemTime`。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    AutosaveRing, ChecksumKind, PayloadEncoding, PersistError, ReadSource, RecoveryStatus,
    SaveCodec, SaveSlotKind, SaveSlotManager, SaveSlotStore, SlotHealth, SlotPreview,
    TEMP_FILE_SUFFIX, atomic_write_with_backup, backup_path_for, cleanup_stale_temp_files,
    compute_content_digest, compute_content_digest_hex, load_with_backup_fallback, temp_path_for,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct W5Snapshot {
    turn: u64,
    sector: u32,
    credits: u64,
    commander: String,
    inventory: BTreeMap<String, u32>,
}

fn make_codec(encoding: PayloadEncoding, checksum: ChecksumKind) -> SaveCodec<W5Snapshot> {
    SaveCodec::new(1, encoding, checksum)
}

fn make_snapshot(turn: u64, sector: u32, credits: u64) -> W5Snapshot {
    let mut inventory = BTreeMap::new();
    inventory.insert(String::from("alloy"), u32::try_from(turn % 97).unwrap_or(0));
    inventory.insert(String::from("fuel"), sector.saturating_mul(10));
    inventory.insert(
        String::from("medkit"),
        u32::try_from(turn.wrapping_add(u64::from(sector)) % 13).unwrap_or(0),
    );
    W5Snapshot {
        turn,
        sector,
        credits,
        commander: format!("cmdr_{sector:02}"),
        inventory,
    }
}

fn make_preview(label: &str, ticks: u64) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("wave"), String::from("w5"));
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 0,
        tags,
    }
}

/// 确定性 Xorshift64 伪随机数生成器（零系统时钟与熵源依赖），用于可复现故障注入。
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
}

fn snapshot_dir_blake3(dir: &Path) -> (BTreeMap<String, [u8; 32]>, [u8; 32]) {
    let mut per_file = BTreeMap::new();
    let entries = fs::read_dir(dir).expect("read_dir must succeed");
    for entry in entries {
        let entry = entry.expect("dir entry must succeed");
        let file_type = entry.file_type().expect("file_type must succeed");
        if !file_type.is_file() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .expect("UTF-8 file name expected");
        let bytes = fs::read(entry.path()).expect("read file must succeed");
        per_file.insert(name, compute_content_digest(&bytes));
    }

    let mut aggregate_input = Vec::new();
    for (name, digest) in &per_file {
        aggregate_input.extend_from_slice(name.as_bytes());
        aggregate_input.push(0);
        aggregate_input.extend_from_slice(digest);
    }
    let aggregate_digest = compute_content_digest(&aggregate_input);
    (per_file, aggregate_digest)
}

#[test]
fn w5_autosave_ring_boundary_quotas_generation_order_and_wraparound_guard() {
    // 1. Capacity 0 must always be rejected without panic.
    assert!(matches!(
        AutosaveRing::new("autosave", 0),
        Err(PersistError::InvalidAutosaveQuota { max_slots: 0 })
    ));
    assert!(matches!(
        AutosaveRing::with_default_prefix(0),
        Err(PersistError::InvalidAutosaveQuota { max_slots: 0 })
    ));
    let mut quota_probe = AutosaveRing::with_default_prefix(2).expect("quota 2 valid");
    assert!(matches!(
        quota_probe.set_max_slots(0),
        Err(PersistError::InvalidAutosaveQuota { max_slots: 0 })
    ));
    assert_eq!(quota_probe.max_slots(), 2);

    // 2. Capacity 1 circular overwrite retains strictly 1 ring slot and never touches manual slots.
    let temp_dir = TempDir::new().expect("create TempDir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create SaveSlotManager");
    let codec = make_codec(PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);

    let _ = manager
        .save_slot(
            "manual_anchor",
            &codec,
            &make_snapshot(0, 1, 500),
            &make_preview("manual_anchor", 10),
        )
        .expect("save manual anchor");

    let mut ring_one = AutosaveRing::new("auto", 1).expect("quota 1 valid");
    for step in 1_u64..=8 {
        let rep = ring_one
            .record_autosave(
                &mut manager,
                &codec,
                &make_snapshot(step, 1, step * 100),
                &make_preview(&format!("one_{step}"), step * 60),
            )
            .expect("record autosave quota 1");
        assert_eq!(rep.sequence, step);
        assert_eq!(rep.written_slot, format!("auto_{step:06}"));
        assert_eq!(rep.retained_slots, vec![format!("auto_{step:06}")]);
        if step == 1 {
            assert!(rep.evicted_slots.is_empty());
        } else {
            assert_eq!(rep.evicted_slots, vec![format!("auto_{:06}", step - 1)]);
        }
    }
    assert!(manager.slot_meta("manual_anchor").is_ok());

    // 3. Digit-width crossing (999_999 -> 1_000_000) and u64::MAX saturation stability.
    let wrap_dir = TempDir::new().expect("create wrap TempDir");
    let mut wrap_manager = SaveSlotManager::new(wrap_dir.path()).expect("create wrap manager");

    // Seed two slots across 6-digit / 7-digit boundary with tied logical_version = u64::MAX.
    let _ = wrap_manager
        .save_slot_with_kind(
            "ring_999999",
            SaveSlotKind::Autosave,
            u64::MAX,
            &codec,
            &make_snapshot(999_999, 9, 999),
            &make_preview("s999999", 999_999),
        )
        .expect("seed 999999");
    let _ = wrap_manager
        .save_slot_with_kind(
            "ring_1000000",
            SaveSlotKind::Autosave,
            u64::MAX,
            &codec,
            &make_snapshot(1_000_000, 10, 1000),
            &make_preview("s1000000", 1_000_000),
        )
        .expect("seed 1000000");

    let mut wrap_ring = AutosaveRing::new("ring", 2).expect("create wrap ring");
    wrap_ring
        .sync_from_manager(&wrap_manager)
        .expect("sync wrap ring");
    assert_eq!(wrap_ring.next_sequence(), 1_000_001);

    // Numeric sequence ordering must rank 1_000_000 newer than 999_999 despite lexicographical order.
    let ordered_before: Vec<String> = wrap_ring
        .list_ring_slots(&wrap_manager)
        .expect("list wrap ring")
        .into_iter()
        .map(|m| m.slot_name)
        .collect();
    assert_eq!(
        ordered_before,
        vec![String::from("ring_1000000"), String::from("ring_999999")]
    );

    // Recording next autosave with saturated logical_version = u64::MAX must evict 999999, keep 1000001 & 1000000.
    let rep_next = wrap_ring
        .record_autosave(
            &mut wrap_manager,
            &codec,
            &make_snapshot(1_000_001, 10, 1001),
            &make_preview("s1000001", 1_000_001),
        )
        .expect("record 1000001");
    assert_eq!(rep_next.logical_version, u64::MAX);
    assert_eq!(rep_next.written_slot, "ring_1000001");
    assert_eq!(rep_next.evicted_slots, vec![String::from("ring_999999")]);
    assert_eq!(
        rep_next.retained_slots,
        vec![String::from("ring_1000001"), String::from("ring_1000000")]
    );

    // Seed u64::MAX sequence slot and verify zero panic / zero wrap-to-0 under quota 1.
    let max_slot_name = format!("ring_{}", u64::MAX);
    let _ = wrap_manager
        .save_slot_with_kind(
            &max_slot_name,
            SaveSlotKind::Autosave,
            u64::MAX,
            &codec,
            &make_snapshot(u64::MAX - 1, 11, 1100),
            &make_preview("s_max_prev", 100),
        )
        .expect("seed u64::MAX slot");
    wrap_ring.set_max_slots(1).expect("set quota 1");
    wrap_ring
        .sync_from_manager(&wrap_manager)
        .expect("sync at u64::MAX");
    assert_eq!(wrap_ring.next_sequence(), u64::MAX);

    let rep_sat = wrap_ring
        .record_autosave(
            &mut wrap_manager,
            &codec,
            &make_snapshot(u64::MAX, 12, 1200),
            &make_preview("s_max_new", 200),
        )
        .expect("record at saturated u64::MAX");
    assert_eq!(rep_sat.sequence, u64::MAX);
    assert_eq!(rep_sat.written_slot, max_slot_name);
    assert_eq!(rep_sat.retained_slots, vec![max_slot_name.clone()]);
    assert!(rep_sat.write_report.backup_updated);
    assert_eq!(wrap_ring.next_sequence(), u64::MAX);

    let loaded_sat = wrap_manager
        .load_slot(&max_slot_name, &codec)
        .expect("load saturated slot");
    assert_eq!(loaded_sat.loaded.data.credits, 1200);
}

#[test]
fn w5_autosave_ring_prune_evicts_corrupted_ring_slots_before_healthy_ones() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = make_codec(PayloadEncoding::Ron, ChecksumKind::Blake3);
    let mut ring = AutosaveRing::new("auto", 2).expect("create ring");

    let _ = ring
        .record_autosave(
            &mut manager,
            &codec,
            &make_snapshot(1, 1, 100),
            &make_preview("a1", 10),
        )
        .expect("save a1");
    let _ = ring
        .record_autosave(
            &mut manager,
            &codec,
            &make_snapshot(2, 1, 200),
            &make_preview("a2", 20),
        )
        .expect("save a2");

    // Corrupt auto_000002 completely (no valid .bak exists for a newly created slot).
    let slot2_path = manager.primary_path("auto_000002").expect("slot2 path");
    fs::write(&slot2_path, b"CORRUPTED_DATA").expect("corrupt slot2");

    // Recording auto_000003 should evict corrupted auto_000002 instead of healthy auto_000001.
    let rep = ring
        .record_autosave(
            &mut manager,
            &codec,
            &make_snapshot(3, 1, 300),
            &make_preview("a3", 30),
        )
        .expect("save a3");
    assert_eq!(rep.evicted_slots, vec![String::from("auto_000002")]);
    assert_eq!(
        rep.retained_slots,
        vec![String::from("auto_000003"), String::from("auto_000001")]
    );

    let summary = manager.verify_all_slots().expect("verify_all_slots");
    assert!(summary.all_primary_healthy());
    assert_eq!(summary.total_slots, 2);
}

#[test]
fn w5_fault_injection_backup_fallback_and_dual_corruption_errors() {
    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
            let temp_dir = TempDir::new().expect("create TempDir");
            let primary_path = temp_dir.path().join("campaign.ubnd");
            let backup_path = backup_path_for(&primary_path);
            let codec = make_codec(encoding, checksum);

            let safe_state = make_snapshot(10, 2, 1000);
            let latest_state = make_snapshot(20, 3, 2500);
            let safe_bytes = codec
                .encode(&safe_state, &make_preview("safe_v1", 100))
                .expect("encode safe");
            let latest_bytes = codec
                .encode(&latest_state, &make_preview("latest_v2", 200))
                .expect("encode latest");

            let rep_safe = atomic_write_with_backup(&primary_path, &safe_bytes).expect("write v1");
            let _ = atomic_write_with_backup(&primary_path, &latest_bytes).expect("write v2");
            assert!(backup_path.exists());

            // 1. Zero-byte primary -> recover from .bak.
            fs::write(&primary_path, []).expect("write zero-byte primary");
            let rec_zero = load_with_backup_fallback(&primary_path, &codec)
                .expect("zero-byte primary must recover from .bak");
            assert_eq!(rec_zero.source, ReadSource::BackupFallback);
            assert_eq!(rec_zero.status, RecoveryStatus::RecoveredFromBackup);
            assert_eq!(rec_zero.loaded.data, safe_state);
            assert_eq!(rec_zero.content_digest, rep_safe.content_digest);
            assert!(matches!(
                rec_zero.primary_error,
                Some(PersistError::TruncatedEnvelope { actual: 0, .. })
            ));

            // 2. Truncated primary at multiple boundaries -> recover from .bak.
            for cut in [
                1_usize,
                4,
                12,
                23,
                latest_bytes.len() / 2,
                latest_bytes.len() - 1,
            ] {
                fs::write(&primary_path, &latest_bytes[..cut]).expect("write truncated primary");
                let rec = load_with_backup_fallback(&primary_path, &codec)
                    .expect("truncated primary must recover from .bak");
                assert!(rec.recovered_from_backup());
                assert_eq!(rec.loaded.data, safe_state);
                assert!(rec.primary_error.is_some());
            }

            // 3. Magic mismatch -> recover from .bak with InvalidMagic.
            let mut bad_magic = latest_bytes.clone();
            bad_magic[0..4].copy_from_slice(b"NOPE");
            fs::write(&primary_path, &bad_magic).expect("write bad magic");
            let rec_magic = load_with_backup_fallback(&primary_path, &codec)
                .expect("bad magic must recover from .bak");
            assert!(rec_magic.recovered_from_backup());
            assert_eq!(rec_magic.loaded.data, safe_state);
            assert!(matches!(
                rec_magic.primary_error,
                Some(PersistError::InvalidMagic {
                    found: [b'N', b'O', b'P', b'E']
                })
            ));

            // 4. Deterministic pseudo-random single/multi-bit flips across the entire envelope.
            let mut rng = DeterministicRng::new(0x5755_2026_0001);
            for _ in 0..32 {
                let mut flipped = latest_bytes.clone();
                let len_u64 = u64::try_from(flipped.len()).unwrap_or(1);
                let pos = usize::try_from(rng.next_u64() % len_u64).unwrap_or(0);
                let bit = u8::try_from(rng.next_u64() % 8).unwrap_or(0);
                flipped[pos] ^= 1_u8 << bit;
                fs::write(&primary_path, &flipped).expect("write bit-flipped primary");

                let rec = load_with_backup_fallback(&primary_path, &codec)
                    .expect("bit-flipped primary must recover from .bak without panic");
                assert!(rec.recovered_from_backup());
                assert_eq!(rec.loaded.data, safe_state);
                assert!(rec.primary_error.is_some());
            }

            // 5. Checksum mismatch -> recover from .bak with ChecksumMismatch.
            let mut bad_checksum = latest_bytes.clone();
            if let Some(last) = bad_checksum.last_mut() {
                *last ^= 0x80;
            }
            fs::write(&primary_path, &bad_checksum).expect("write bad checksum");
            let rec_ck = load_with_backup_fallback(&primary_path, &codec)
                .expect("bad checksum must recover from .bak");
            assert!(rec_ck.recovered_from_backup());
            assert_eq!(rec_ck.loaded.data, safe_state);
            assert!(matches!(
                rec_ck.primary_error,
                Some(PersistError::ChecksumMismatch { .. })
            ));

            // 6. Dual corruption (primary AND .bak both corrupted) -> structured BackupFallbackFailed
            //    with zero panic and without silently overwriting either file.
            let mut bad_bak = safe_bytes.clone();
            if let Some(last) = bad_bak.last_mut() {
                *last ^= 0x3c;
            }
            fs::write(&primary_path, b"BAD!").expect("corrupt primary");
            fs::write(&backup_path, &bad_bak).expect("corrupt backup");

            let err = load_with_backup_fallback(&primary_path, &codec)
                .expect_err("dual corruption must fail with structured error");
            match err {
                PersistError::BackupFallbackFailed { primary, backup } => {
                    assert!(matches!(*primary, PersistError::TruncatedEnvelope { .. }));
                    assert!(matches!(*backup, PersistError::ChecksumMismatch { .. }));
                }
                other => panic!("expected BackupFallbackFailed, got {other:?}"),
            }
            // Neither file was silently overwritten.
            assert_eq!(fs::read(&primary_path).expect("read primary"), b"BAD!");
            assert_eq!(fs::read(&backup_path).expect("read backup"), bad_bak);
        }
    }
}

#[test]
fn w5_stale_tmp_half_write_cleanup_and_same_dir_atomic_replace() {
    let temp_dir = TempDir::new().expect("create TempDir");
    let saves_dir = temp_dir.path().join("saves");
    fs::create_dir_all(&saves_dir).expect("create saves dir");

    let mut manager = SaveSlotManager::new(&saves_dir).expect("create manager");
    let store = SaveSlotStore::new(&saves_dir);
    let codec = make_codec(PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3);

    // Write slot_alpha twice so both .ubnd and .ubnd.bak exist.
    let _ = manager
        .save_slot(
            "slot_alpha",
            &codec,
            &make_snapshot(1, 1, 100),
            &make_preview("a1", 10),
        )
        .expect("write a1");
    let _ = manager
        .save_slot(
            "slot_alpha",
            &codec,
            &make_snapshot(2, 1, 200),
            &make_preview("a2", 20),
        )
        .expect("write a2");

    let primary_path = manager.primary_path("slot_alpha").expect("primary path");
    let backup_path = manager.backup_path("slot_alpha").expect("backup path");
    let primary_tmp = temp_path_for(&primary_path);
    let backup_tmp = temp_path_for(&backup_path);
    let orphan_tmp = saves_dir.join(format!(".ubnd-crash-orphan{TEMP_FILE_SUFFIX}"));
    let nested_dir = saves_dir.join("ignored_subdir.tmp");

    // Simulate crash-leftover .tmp half-write files alongside a subdirectory ending in .tmp.
    fs::write(&primary_tmp, b"PARTIAL_PRIMARY_BYTES").expect("write primary tmp");
    fs::write(&backup_tmp, b"PARTIAL_BACKUP_BYTES").expect("write backup tmp");
    fs::write(&orphan_tmp, b"ORPHAN_HALF_WRITE").expect("write orphan tmp");
    fs::create_dir_all(&nested_dir).expect("create subdir");

    // Stale .tmp files must never pollute slot listings or slot verification.
    assert_eq!(
        manager.list_slot_names().expect("list_slot_names"),
        vec![String::from("slot_alpha")]
    );
    assert_eq!(
        store.list_slots().expect("store list_slots"),
        vec![String::from("slot_alpha")]
    );
    let summary = manager.verify_all_slots().expect("verify_all_slots");
    assert_eq!(summary.total_slots, 1);
    assert_eq!(summary.entries[0].health, SlotHealth::Healthy);

    // Next atomic write to slot_alpha cleans its own direct .tmp files while preserving healthy .bak promotion.
    let _ = manager
        .save_slot(
            "slot_alpha",
            &codec,
            &make_snapshot(3, 2, 300),
            &make_preview("a3", 30),
        )
        .expect("write a3");
    assert!(!primary_tmp.exists());
    assert!(!backup_tmp.exists());
    assert!(orphan_tmp.exists());

    // Re-seed another stale .tmp file and invoke deterministic directory-wide cleanup.
    let extra_tmp = saves_dir.join("autosave_000099.ubnd.tmp");
    fs::write(&extra_tmp, b"HALF_WRITE").expect("write extra tmp");

    let removed: Vec<PathBuf> = manager
        .cleanup_stale_temp_files()
        .expect("cleanup_stale_temp_files");
    assert_eq!(removed, vec![orphan_tmp.clone(), extra_tmp.clone()]);
    assert!(!orphan_tmp.exists());
    assert!(!extra_tmp.exists());

    // Valid .ubnd, .ubnd.bak, and non-file subdirectories remain untouched.
    assert!(primary_path.exists());
    assert!(backup_path.exists());
    assert!(nested_dir.is_dir());

    // Calling cleanup again on a clean directory or non-existent directory is a deterministic no-op.
    assert!(
        store
            .cleanup_stale_temp_files()
            .expect("second cleanup")
            .is_empty()
    );
    assert!(
        cleanup_stale_temp_files(&temp_dir.path().join("nonexistent"))
            .expect("nonexistent cleanup")
            .is_empty()
    );

    // Verify loaded data is intact after all cleanups.
    let loaded = manager.load_slot("slot_alpha", &codec).expect("load a3");
    assert_eq!(loaded.source, ReadSource::Primary);
    assert_eq!(loaded.loaded.data.credits, 300);
}

#[test]
fn w5_sixty_round_autosave_rotation_dual_run_blake3_bit_identical() {
    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        let dir_a = TempDir::new().expect("create dir_a");
        let dir_b = TempDir::new().expect("create dir_b");

        let execute_60_rounds = |root: &Path| {
            let mut manager = SaveSlotManager::new(root).expect("create manager");
            let mut ring = AutosaveRing::new("autosave", 4).expect("create ring");
            let codec = make_codec(encoding, ChecksumKind::Blake3);

            // Seed a manual slot written twice (primary + .bak) to verify isolation across 60 rounds.
            let _ = manager
                .save_slot(
                    "manual_campaign",
                    &codec,
                    &make_snapshot(0, 1, 500),
                    &make_preview("manual_v1", 10),
                )
                .expect("save manual v1");
            let _ = manager
                .save_slot(
                    "manual_campaign",
                    &codec,
                    &make_snapshot(0, 1, 750),
                    &make_preview("manual_v2", 20),
                )
                .expect("save manual v2");

            let mut step_digests = Vec::with_capacity(60);
            for round in 1_u64..=60 {
                // Mid-run quota adjustment to exercise dynamic shrinking & re-expanding deterministically.
                if round == 25 {
                    ring.set_max_slots(2).expect("shrink quota to 2");
                } else if round == 45 {
                    ring.set_max_slots(3).expect("expand quota to 3");
                }

                let sector = u32::try_from((round % 5) + 1).unwrap_or(1);
                let report = ring
                    .record_autosave(
                        &mut manager,
                        &codec,
                        &make_snapshot(round, sector, round * 125),
                        &make_preview(&format!("auto_round_{round:02}"), round * 60),
                    )
                    .expect("record autosave round");
                assert_eq!(report.sequence, round);
                assert!(report.retained_slots.len() <= ring.max_slots());
                step_digests.push(report.write_report.content_digest);
            }

            // No stray .tmp files may remain after 60 consecutive atomic writes.
            assert!(
                manager
                    .cleanup_stale_temp_files()
                    .expect("cleanup after 60 rounds")
                    .is_empty()
            );

            let retained = ring.list_ring_slots(&manager).expect("list retained");
            assert_eq!(retained.len(), 3);
            assert_eq!(
                retained
                    .iter()
                    .map(|m| m.slot_name.as_str())
                    .collect::<Vec<_>>(),
                vec!["autosave_000060", "autosave_000059", "autosave_000058"]
            );

            // Verify manual slot remained untouched throughout all 60 rounds.
            let manual = manager
                .load_slot("manual_campaign", &codec)
                .expect("manual intact");
            assert_eq!(manual.loaded.data.credits, 750);

            let summary = manager.verify_all_slots().expect("verify_all_slots");
            assert!(summary.all_primary_healthy());
            assert_eq!(summary.total_slots, 4);

            let (per_file_blake3, dir_blake3) = snapshot_dir_blake3(root);
            (step_digests, retained, summary, per_file_blake3, dir_blake3)
        };

        let (steps_a, retained_a, summary_a, files_a, dir_hash_a) = execute_60_rounds(dir_a.path());
        let (steps_b, retained_b, summary_b, files_b, dir_hash_b) = execute_60_rounds(dir_b.path());

        assert_eq!(steps_a, steps_b, "60-round step BLAKE3 digests must match");
        assert_eq!(retained_a, retained_b, "retained slot metas must match");
        assert_eq!(summary_a, summary_b, "verification summaries must match");
        assert_eq!(
            files_a, files_b,
            "per-file BLAKE3 digests across dual runs must be bit-identical"
        );
        assert_eq!(
            dir_hash_a, dir_hash_b,
            "aggregate directory BLAKE3 hash must be identical"
        );
        assert_eq!(
            compute_content_digest_hex(&dir_hash_a),
            compute_content_digest_hex(&dir_hash_b)
        );
    }
}
