//! `unbound-engine-persist` 原子落盘、`.bak` 回退恢复、确定性多槽位管理与自动存档轮转环集成测试。
//!
//! 100% 纯 CPU 无头确定性测试：零 `HashMap`/`HashSet`/`Instant::now`/`SystemTime`。

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    AutosaveRing, ChecksumKind, PayloadEncoding, PersistError, ReadSource, RecoveryStatus,
    SaveCodec, SaveSlotKind, SaveSlotManager, SlotHealth, SlotPreview, atomic_write_with_backup,
    backup_path_for, compute_content_digest, load_with_backup_fallback,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignV1 {
    chapter: u32,
    gold: u64,
    hero: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignV2 {
    chapter: u32,
    gold: u64,
    hero: String,
    flags: BTreeMap<String, bool>,
}

fn make_v2_codec(encoding: PayloadEncoding) -> SaveCodec<CampaignV2> {
    let mut codec = SaveCodec::new(2, encoding, ChecksumKind::Blake3);
    codec
        .migrations_mut()
        .register_typed::<CampaignV1, CampaignV2, _>(1, |v1| {
            let mut flags = BTreeMap::new();
            flags.insert(String::from("migrated_from_v1"), true);
            Ok(CampaignV2 {
                chapter: v1.chapter,
                gold: v1.gold,
                hero: v1.hero,
                flags,
            })
        });
    codec
}

fn make_v1_codec(encoding: PayloadEncoding) -> SaveCodec<CampaignV1> {
    SaveCodec::new(1, encoding, ChecksumKind::Blake3)
}

fn make_preview(label: &str, ticks: u64) -> SlotPreview {
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 0,
        tags: BTreeMap::new(),
    }
}

fn make_state(chapter: u32, gold: u64, hero: &str) -> CampaignV2 {
    let mut flags = BTreeMap::new();
    flags.insert(String::from("tutorial_done"), true);
    flags.insert(String::from("hardcore"), chapter % 2 == 0);
    CampaignV2 {
        chapter,
        gold,
        hero: hero.to_owned(),
        flags,
    }
}

fn snapshot_dir_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut snapshot = BTreeMap::new();
    let entries = fs::read_dir(dir).expect("read_dir must succeed");
    for entry in entries {
        let entry = entry.expect("dir entry must succeed");
        let name = entry
            .file_name()
            .into_string()
            .expect("UTF-8 file name expected");
        let bytes = fs::read(entry.path()).expect("read file bytes must succeed");
        snapshot.insert(name, bytes);
    }
    snapshot
}

#[test]
fn atomic_write_verifies_digest_and_promotes_healthy_backup() {
    let temp_dir = TempDir::new().expect("TempDir must be created");
    let primary_path = temp_dir.path().join("campaign.ubnd");
    let backup_path = backup_path_for(&primary_path);
    let codec = make_v2_codec(PayloadEncoding::MsgPackNamed);

    let s1 = make_state(1, 100, "Aria");
    let s2 = make_state(2, 250, "Aria");
    let s3 = make_state(3, 500, "Aria");

    let bytes_1 = codec
        .encode(&s1, &make_preview("ch1", 100))
        .expect("encode s1");
    let bytes_2 = codec
        .encode(&s2, &make_preview("ch2", 200))
        .expect("encode s2");
    let bytes_3 = codec
        .encode(&s3, &make_preview("ch3", 300))
        .expect("encode s3");

    // First write creates primary only; no prior primary to promote.
    let rep1 = atomic_write_with_backup(&primary_path, &bytes_1).expect("write s1");
    assert_eq!(rep1.path, primary_path);
    assert_eq!(rep1.backup_path, backup_path);
    assert_eq!(rep1.bytes_written, bytes_1.len());
    assert_eq!(rep1.content_digest, compute_content_digest(&bytes_1));
    assert!(!rep1.backup_updated);
    assert!(rep1.previous_primary_digest.is_none());
    assert!(primary_path.exists());
    assert!(!backup_path.exists());

    // Second write promotes healthy primary (s1) to .bak before replacing primary with s2.
    let rep2 = atomic_write_with_backup(&primary_path, &bytes_2).expect("write s2");
    assert!(rep2.backup_updated);
    assert_eq!(rep2.previous_primary_digest, Some(rep1.content_digest));
    assert_eq!(rep2.content_digest, compute_content_digest(&bytes_2));
    assert_eq!(fs::read(&primary_path).expect("read primary"), bytes_2);
    assert_eq!(fs::read(&backup_path).expect("read backup"), bytes_1);

    // Reject malformed incoming bytes before touching primary or backup.
    let corrupted_input = vec![0xde, 0xad, 0xbe, 0xef];
    let bad_write = atomic_write_with_backup(&primary_path, &corrupted_input);
    assert!(matches!(
        bad_write,
        Err(PersistError::TruncatedEnvelope { .. })
    ));
    assert_eq!(fs::read(&primary_path).expect("primary intact"), bytes_2);
    assert_eq!(fs::read(&backup_path).expect("backup intact"), bytes_1);

    // Corrupt primary on disk, then write s3: corrupted primary must NOT overwrite healthy .bak (s1).
    let mut damaged_primary = bytes_2.clone();
    if let Some(last) = damaged_primary.last_mut() {
        *last ^= 0xff;
    }
    fs::write(&primary_path, &damaged_primary).expect("write damaged primary");

    let rep3 = atomic_write_with_backup(&primary_path, &bytes_3).expect("write s3");
    assert!(!rep3.backup_updated);
    assert!(rep3.previous_primary_digest.is_none());
    assert_eq!(fs::read(&primary_path).expect("primary is s3"), bytes_3);
    assert_eq!(fs::read(&backup_path).expect("backup stays s1"), bytes_1);
}

#[test]
fn load_with_backup_fallback_recovers_from_truncated_half_write_and_bit_flip() {
    let temp_dir = TempDir::new().expect("TempDir must be created");
    let primary_path = temp_dir.path().join("hero.ubnd");
    let backup_path = backup_path_for(&primary_path);
    let codec = make_v2_codec(PayloadEncoding::Ron);

    let s1 = make_state(1, 111, "Bram");
    let s2 = make_state(2, 222, "Bram");
    let bytes_1 = codec
        .encode(&s1, &make_preview("v1", 10))
        .expect("encode s1");
    let bytes_2 = codec
        .encode(&s2, &make_preview("v2", 20))
        .expect("encode s2");

    let rep1 = atomic_write_with_backup(&primary_path, &bytes_1).expect("write s1");
    let rep2 = atomic_write_with_backup(&primary_path, &bytes_2).expect("write s2");

    // Healthy primary load returns PrimaryHealthy with no primary_error.
    let healthy = load_with_backup_fallback(&primary_path, &codec).expect("load healthy");
    assert_eq!(healthy.source, ReadSource::Primary);
    assert_eq!(healthy.status, RecoveryStatus::PrimaryHealthy);
    assert!(!healthy.recovered_from_backup());
    assert_eq!(healthy.loaded.data, s2);
    assert_eq!(healthy.loaded_path, primary_path);
    assert_eq!(healthy.content_digest, rep2.content_digest);
    assert_eq!(healthy.bytes_read, bytes_2.len());
    assert!(healthy.primary_error.is_none());
    assert!(healthy.primary_error_summary.is_none());

    // Case A: zero-byte truncated primary -> recovers s1 from .bak.
    fs::write(&primary_path, []).expect("truncate primary to 0");
    let rec_empty = load_with_backup_fallback(&primary_path, &codec).expect("recover from empty");
    assert_eq!(rec_empty.source, ReadSource::BackupFallback);
    assert_eq!(rec_empty.status, RecoveryStatus::RecoveredFromBackup);
    assert!(rec_empty.recovered_from_backup());
    assert_eq!(rec_empty.loaded.data, s1);
    assert_eq!(rec_empty.loaded_path, backup_path);
    assert_eq!(rec_empty.content_digest, rep1.content_digest);
    assert!(matches!(
        rec_empty.primary_error,
        Some(PersistError::TruncatedEnvelope { .. })
    ));
    assert!(rec_empty.primary_error_summary.is_some());

    // Case B: half-written primary (truncated mid-payload) -> recovers s1 from .bak.
    let half_len = bytes_2.len() / 2;
    fs::write(&primary_path, &bytes_2[..half_len]).expect("write half primary");
    let rec_half = load_with_backup_fallback(&primary_path, &codec).expect("recover from half");
    assert!(rec_half.recovered_from_backup());
    assert_eq!(rec_half.loaded.data, s1);
    assert!(matches!(
        rec_half.primary_error,
        Some(PersistError::TruncatedEnvelope { .. } | PersistError::PayloadLengthMismatch { .. })
    ));

    // Case C: single-bit flip in primary checksum -> recovers s1 from .bak.
    let mut flipped = bytes_2.clone();
    if let Some(last) = flipped.last_mut() {
        *last ^= 0x01;
    }
    fs::write(&primary_path, &flipped).expect("write bit-flipped primary");
    let rec_flip = load_with_backup_fallback(&primary_path, &codec).expect("recover from flip");
    assert!(rec_flip.recovered_from_backup());
    assert_eq!(rec_flip.loaded.data, s1);
    assert!(matches!(
        rec_flip.primary_error,
        Some(PersistError::ChecksumMismatch { .. })
    ));

    // Case D: primary removed completely while .bak remains intact -> recovers s1 from .bak.
    fs::remove_file(&primary_path).expect("remove primary");
    let rec_missing =
        load_with_backup_fallback(&primary_path, &codec).expect("recover from missing primary");
    assert!(rec_missing.recovered_from_backup());
    assert_eq!(rec_missing.loaded.data, s1);
    assert!(matches!(
        rec_missing.primary_error,
        Some(PersistError::Io { .. })
    ));
}

#[test]
fn load_with_backup_fallback_migrates_backup_schema_on_recovery() {
    let temp_dir = TempDir::new().expect("TempDir must be created");
    let primary_path = temp_dir.path().join("legacy.ubnd");

    let v1_codec = make_v1_codec(PayloadEncoding::Ron);
    let v2_codec = make_v2_codec(PayloadEncoding::Ron);

    let v1_state = CampaignV1 {
        chapter: 4,
        gold: 999,
        hero: String::from("Cael"),
    };
    let v2_state = make_state(5, 1200, "Cael");

    let v1_bytes = v1_codec
        .encode(&v1_state, &make_preview("legacy_v1", 400))
        .expect("encode v1");
    let v2_bytes = v2_codec
        .encode(&v2_state, &make_preview("current_v2", 500))
        .expect("encode v2");

    let _ = atomic_write_with_backup(&primary_path, &v1_bytes).expect("write v1");
    let _ = atomic_write_with_backup(&primary_path, &v2_bytes).expect("write v2");

    // Truncate v2 primary so recovery falls back to v1 .bak and migrates v1 -> v2 seamlessly.
    fs::write(&primary_path, b"UBND").expect("truncate primary");

    let recovered = load_with_backup_fallback(&primary_path, &v2_codec).expect("migrate fallback");
    assert!(recovered.recovered_from_backup());
    assert_eq!(recovered.loaded.migrated_from, Some(1));
    assert_eq!(recovered.loaded.data.chapter, 4);
    assert_eq!(recovered.loaded.data.gold, 999);
    assert_eq!(recovered.loaded.data.hero, "Cael");
    assert_eq!(
        recovered.loaded.data.flags.get("migrated_from_v1"),
        Some(&true)
    );
}

#[test]
fn load_with_backup_fallback_reports_precise_dual_corruption_error() {
    let temp_dir = TempDir::new().expect("TempDir must be created");
    let primary_path = temp_dir.path().join("dual_bad.ubnd");
    let backup_path = backup_path_for(&primary_path);
    let codec = make_v2_codec(PayloadEncoding::MsgPackNamed);

    // Neither primary nor backup exists -> returns primary Io error directly.
    let missing = load_with_backup_fallback(&primary_path, &codec);
    assert!(matches!(missing, Err(PersistError::Io { .. })));

    let bytes_1 = codec
        .encode(&make_state(1, 10, "Dax"), &make_preview("one", 1))
        .expect("encode 1");
    let bytes_2 = codec
        .encode(&make_state(2, 20, "Dax"), &make_preview("two", 2))
        .expect("encode 2");
    let _ = atomic_write_with_backup(&primary_path, &bytes_1).expect("write 1");
    let _ = atomic_write_with_backup(&primary_path, &bytes_2).expect("write 2");

    // Truncate primary AND flip checksum byte in .bak.
    fs::write(&primary_path, b"UBND_SHORT").expect("truncate primary");
    let mut bad_bak = fs::read(&backup_path).expect("read backup");
    if let Some(last) = bad_bak.last_mut() {
        *last ^= 0xaa;
    }
    fs::write(&backup_path, &bad_bak).expect("corrupt backup");

    let err = load_with_backup_fallback(&primary_path, &codec)
        .expect_err("dual corruption must return BackupFallbackFailed");
    match err {
        PersistError::BackupFallbackFailed { primary, backup } => {
            assert!(matches!(*primary, PersistError::TruncatedEnvelope { .. }));
            assert!(matches!(*backup, PersistError::ChecksumMismatch { .. }));
        }
        other => panic!("expected BackupFallbackFailed, got {other:?}"),
    }
}

#[test]
fn slot_manager_blocks_path_traversal_and_illegal_slot_names() {
    let temp_dir = TempDir::new().expect("TempDir must be created");
    let saves_root = temp_dir.path().join("saves");
    let mut manager = SaveSlotManager::new(&saves_root).expect("create manager");
    let codec = make_v2_codec(PayloadEncoding::Ron);
    let state = make_state(1, 50, "Eve");
    let preview = make_preview("safe", 1);

    let overlong = "a".repeat(65);
    let forbidden_names = [
        "",
        ".",
        "..",
        "../escape",
        "a/../b",
        "sub/dir",
        "sub\\dir",
        "/abs/path",
        "\\win\\path",
        "slot\0null",
        "slot name",
        "slot.ubnd",
        "CON",
        "NUL",
        "COM1",
        "LPT9",
        overlong.as_str(),
    ];

    for bad in forbidden_names {
        assert!(
            matches!(
                manager.primary_path(bad),
                Err(PersistError::InvalidSlotName(_))
            ),
            "primary_path should reject {bad:?}"
        );
        assert!(
            matches!(
                manager.backup_path(bad),
                Err(PersistError::InvalidSlotName(_))
            ),
            "backup_path should reject {bad:?}"
        );
        assert!(
            matches!(
                manager.save_slot(bad, &codec, &state, &preview),
                Err(PersistError::InvalidSlotName(_))
            ),
            "save_slot should reject {bad:?}"
        );
        assert!(
            matches!(
                manager.load_slot(bad, &codec),
                Err(PersistError::InvalidSlotName(_))
            ),
            "load_slot should reject {bad:?}"
        );
        assert!(
            matches!(
                manager.delete_slot(bad),
                Err(PersistError::InvalidSlotName(_))
            ),
            "delete_slot should reject {bad:?}"
        );
        assert!(
            matches!(
                manager.slot_meta(bad),
                Err(PersistError::InvalidSlotName(_))
            ),
            "slot_meta should reject {bad:?}"
        );
        assert!(
            matches!(
                AutosaveRing::new(bad, 3),
                Err(PersistError::InvalidSlotName(_))
            ),
            "AutosaveRing::new should reject {bad:?}"
        );
    }

    // Confirm no stray files escaped into the parent directory.
    let parent_entries: Vec<_> = fs::read_dir(temp_dir.path())
        .expect("read parent")
        .collect();
    assert!(parent_entries.is_empty());
}

#[test]
fn slot_manager_orders_slots_deterministically_by_logical_version_and_name() {
    let temp_dir = TempDir::new().expect("TempDir must be created");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = make_v2_codec(PayloadEncoding::Ron);

    assert_eq!(manager.next_logical_version(), 1);

    // Explicit versions including a tie at logical_version = 10 to verify lexicographical tie-break.
    let _ = manager
        .save_slot_at_version(
            "slot_zeta",
            10,
            &codec,
            &make_state(2, 200, "Z"),
            &make_preview("zeta", 200),
        )
        .expect("save zeta");
    let _ = manager
        .save_slot_at_version(
            "slot_alpha",
            10,
            &codec,
            &make_state(2, 201, "A"),
            &make_preview("alpha", 201),
        )
        .expect("save alpha");
    let _ = manager
        .save_slot_at_version(
            "slot_oldest",
            3,
            &codec,
            &make_state(1, 50, "O"),
            &make_preview("oldest", 50),
        )
        .expect("save oldest");
    // Auto-allocated logical version must advance to 11.
    let _ = manager
        .save_slot(
            "slot_newest",
            &codec,
            &make_state(3, 999, "N"),
            &make_preview("newest", 999),
        )
        .expect("save newest");

    let newest_first: Vec<(String, u64)> = manager
        .list_slots()
        .expect("list_slots")
        .into_iter()
        .map(|m| (m.slot_name, m.logical_version))
        .collect();
    assert_eq!(
        newest_first,
        vec![
            (String::from("slot_newest"), 11),
            (String::from("slot_alpha"), 10),
            (String::from("slot_zeta"), 10),
            (String::from("slot_oldest"), 3),
        ]
    );

    let oldest_first: Vec<(String, u64)> = manager
        .list_slots_oldest_first()
        .expect("list_slots_oldest_first")
        .into_iter()
        .map(|m| (m.slot_name, m.logical_version))
        .collect();
    assert_eq!(
        oldest_first,
        vec![
            (String::from("slot_oldest"), 3),
            (String::from("slot_alpha"), 10),
            (String::from("slot_zeta"), 10),
            (String::from("slot_newest"), 11),
        ]
    );

    // Re-opening a fresh SaveSlotManager must resume logical version deterministically at 12.
    let reopened = SaveSlotManager::new(temp_dir.path()).expect("reopen manager");
    assert_eq!(reopened.next_logical_version(), 12);
}

#[test]
fn verify_all_slots_reports_healthy_recovered_and_corrupted_slots() {
    let temp_dir = TempDir::new().expect("TempDir must be created");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = make_v2_codec(PayloadEncoding::MsgPackNamed);

    // 1. slot_a_healthy: written twice so both primary and .bak are valid.
    let _ = manager
        .save_slot(
            "slot_a_healthy",
            &codec,
            &make_state(1, 10, "H1"),
            &make_preview("h1", 10),
        )
        .expect("write h1");
    let _ = manager
        .save_slot(
            "slot_a_healthy",
            &codec,
            &make_state(2, 20, "H2"),
            &make_preview("h2", 20),
        )
        .expect("write h2");

    // 2. slot_b_recovered: written twice, then primary truncated -> recoverable via .bak.
    let _ = manager
        .save_slot(
            "slot_b_recovered",
            &codec,
            &make_state(1, 30, "R1"),
            &make_preview("r1", 30),
        )
        .expect("write r1");
    let _ = manager
        .save_slot(
            "slot_b_recovered",
            &codec,
            &make_state(2, 40, "R2"),
            &make_preview("r2", 40),
        )
        .expect("write r2");
    fs::write(
        manager.primary_path("slot_b_recovered").expect("path"),
        b"TRUNC",
    )
    .expect("truncate r2");

    // 3. slot_c_corrupt_both: written twice, both primary and .bak corrupted.
    let _ = manager
        .save_slot(
            "slot_c_corrupt_both",
            &codec,
            &make_state(1, 50, "C1"),
            &make_preview("c1", 50),
        )
        .expect("write c1");
    let _ = manager
        .save_slot(
            "slot_c_corrupt_both",
            &codec,
            &make_state(2, 60, "C2"),
            &make_preview("c2", 60),
        )
        .expect("write c2");
    fs::write(
        manager.primary_path("slot_c_corrupt_both").expect("path"),
        b"BAD_PRIMARY",
    )
    .expect("corrupt primary");
    fs::write(
        manager.backup_path("slot_c_corrupt_both").expect("path"),
        b"BAD_BACKUP",
    )
    .expect("corrupt backup");

    // 4. slot_d_corrupt_single: written once (no .bak), then primary corrupted.
    let _ = manager
        .save_slot(
            "slot_d_corrupt_single",
            &codec,
            &make_state(1, 70, "S1"),
            &make_preview("s1", 70),
        )
        .expect("write s1");
    fs::write(
        manager.primary_path("slot_d_corrupt_single").expect("path"),
        b"CORRUPT",
    )
    .expect("corrupt single");

    let summary = manager.verify_all_slots().expect("verify_all_slots");
    assert_eq!(summary.total_slots, 4);
    assert_eq!(summary.healthy_count, 1);
    assert_eq!(summary.recovered_count, 1);
    assert_eq!(summary.corrupted_count, 2);
    assert!(!summary.all_valid());
    assert!(!summary.all_primary_healthy());

    let names: Vec<&str> = summary
        .entries
        .iter()
        .map(|e| e.slot_name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "slot_a_healthy",
            "slot_b_recovered",
            "slot_c_corrupt_both",
            "slot_d_corrupt_single",
        ]
    );

    assert_eq!(summary.entries[0].health, SlotHealth::Healthy);
    assert!(summary.entries[0].primary_digest.is_some());
    assert!(summary.entries[0].backup_digest.is_some());

    assert!(matches!(
        summary.entries[1].health,
        SlotHealth::RecoveredViaBackup { .. }
    ));
    assert!(summary.entries[1].primary_digest.is_none());
    assert!(summary.entries[1].backup_digest.is_some());
    assert_eq!(
        summary.entries[1].meta.as_ref().map(|m| m.active_source),
        Some(ReadSource::BackupFallback)
    );

    assert!(matches!(
        summary.entries[2].health,
        SlotHealth::Corrupted {
            backup_error: Some(_),
            ..
        }
    ));
    assert!(summary.entries[2].meta.is_none());

    assert!(matches!(
        summary.entries[3].health,
        SlotHealth::Corrupted {
            backup_error: None,
            ..
        }
    ));
    assert!(summary.entries[3].meta.is_none());
}

#[test]
fn autosave_ring_rotates_deterministically_and_enforces_quota() {
    assert!(matches!(
        AutosaveRing::with_default_prefix(0),
        Err(PersistError::InvalidAutosaveQuota { max_slots: 0 })
    ));

    let temp_dir = TempDir::new().expect("TempDir must be created");
    let mut manager = SaveSlotManager::new(temp_dir.path()).expect("create manager");
    let codec = make_v2_codec(PayloadEncoding::Ron);

    // Create a manual slot that must NEVER be evicted by autosave rotation.
    let _ = manager
        .save_slot(
            "manual_hero",
            &codec,
            &make_state(1, 1000, "Manual"),
            &make_preview("manual", 1000),
        )
        .expect("save manual_hero");

    let mut ring = AutosaveRing::new("autosave", 3).expect("create ring");
    for step in 1_u32..=6 {
        let state = make_state(step, u64::from(step) * 100, "Auto");
        let report = ring
            .record_autosave(
                &mut manager,
                &codec,
                &state,
                &make_preview(&format!("auto_{step}"), u64::from(step) * 60),
            )
            .expect("record autosave");
        assert_eq!(report.sequence, u64::from(step));
        assert_eq!(report.written_slot, format!("autosave_{step:06}"));
        if step <= 3 {
            assert!(report.evicted_slots.is_empty());
        } else {
            let expected_evicted = format!("autosave_{:06}", step - 3);
            assert_eq!(report.evicted_slots, vec![expected_evicted]);
        }
    }

    let retained: Vec<String> = ring
        .list_ring_slots(&manager)
        .expect("list ring slots")
        .into_iter()
        .map(|meta| {
            assert_eq!(meta.kind, SaveSlotKind::Autosave);
            meta.slot_name
        })
        .collect();
    assert_eq!(
        retained,
        vec![
            String::from("autosave_000006"),
            String::from("autosave_000005"),
            String::from("autosave_000004"),
        ]
    );

    // Manual slot remains intact.
    let manual_meta = manager
        .slot_meta("manual_hero")
        .expect("manual_hero intact");
    assert_eq!(manual_meta.kind, SaveSlotKind::Manual);

    // Shrink quota to 1 and prune deterministically.
    ring.set_max_slots(1).expect("set_max_slots(1)");
    let pruned = ring.prune(&manager).expect("prune");
    assert_eq!(
        pruned,
        vec![
            String::from("autosave_000004"),
            String::from("autosave_000005"),
        ]
    );
    let after_prune: Vec<String> = ring
        .list_ring_slots(&manager)
        .expect("list after prune")
        .into_iter()
        .map(|m| m.slot_name)
        .collect();
    assert_eq!(after_prune, vec![String::from("autosave_000006")]);

    // Restart manager and ring from disk: next autosave must advance to autosave_000007.
    let mut reopened_manager = SaveSlotManager::new(temp_dir.path()).expect("reopen manager");
    let mut reopened_ring = AutosaveRing::new("autosave", 1).expect("reopen ring");
    reopened_ring
        .sync_from_manager(&reopened_manager)
        .expect("sync ring");
    assert_eq!(reopened_ring.next_sequence(), 7);

    let next_report = reopened_ring
        .record_autosave(
            &mut reopened_manager,
            &codec,
            &make_state(7, 700, "Auto"),
            &make_preview("auto_7", 420),
        )
        .expect("record 7th autosave");
    assert_eq!(next_report.written_slot, "autosave_000007");
    assert_eq!(
        next_report.evicted_slots,
        vec![String::from("autosave_000006")]
    );
    assert_eq!(
        next_report.retained_slots,
        vec![String::from("autosave_000007")]
    );
}

#[test]
fn dual_run_bit_for_bit_determinism_across_ron_and_msgpack() {
    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        let dir_a = TempDir::new().expect("dir_a");
        let dir_b = TempDir::new().expect("dir_b");

        let run_scenario = |root: &Path| {
            let mut manager = SaveSlotManager::new(root).expect("manager");
            let mut ring = AutosaveRing::new("auto", 2).expect("ring");
            let codec = make_v2_codec(encoding);

            let _ = manager
                .save_slot(
                    "slot_main",
                    &codec,
                    &make_state(1, 100, "Kira"),
                    &make_preview("start", 10),
                )
                .expect("save 1");
            // Overwrite slot_main to produce deterministic .bak promotion.
            let _ = manager
                .save_slot(
                    "slot_main",
                    &codec,
                    &make_state(2, 250, "Kira"),
                    &make_preview("mid", 25),
                )
                .expect("save 2");
            let _ = manager
                .save_slot(
                    "slot_side",
                    &codec,
                    &make_state(2, 300, "Kira"),
                    &make_preview("side", 30),
                )
                .expect("save side");

            for idx in 1_u32..=4 {
                let _ = ring
                    .record_autosave(
                        &mut manager,
                        &codec,
                        &make_state(idx + 2, u64::from(idx) * 50, "Kira"),
                        &make_preview(&format!("auto_{idx}"), u64::from(idx) * 100),
                    )
                    .expect("autosave");
            }

            let metas = manager.list_slots().expect("list_slots");
            let summary = manager.verify_all_slots().expect("verify_all_slots");
            (metas, summary, snapshot_dir_bytes(root))
        };

        let (metas_a, summary_a, files_a) = run_scenario(dir_a.path());
        let (metas_b, summary_b, files_b) = run_scenario(dir_b.path());

        assert_eq!(metas_a, metas_b);
        assert_eq!(summary_a, summary_b);
        assert!(summary_a.all_primary_healthy());
        assert_eq!(files_a, files_b);
    }
}
