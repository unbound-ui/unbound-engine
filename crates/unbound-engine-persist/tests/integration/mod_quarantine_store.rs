use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, ModFingerprintEntry, ModQuarantineCatalog, ModQuarantineEntry,
    ModQuarantineEntryStatus, ModQuarantineError, ModQuarantineFaultInjection, ModQuarantineFilter,
    ModQuarantineJournalState, ModQuarantineOperation, ModQuarantinePrunePolicy,
    ModQuarantineRecoveryJournal, ModQuarantineRecoveryOutcome, ModQuarantineStore,
    ModSaveOpenDecision, ModSavePolicyConfig, ModStackFingerprint, POLICY_DIAG_MANIFEST_HASH_DRIFT,
    POLICY_DIAG_PROTECTED_MOD_MISSING, POLICY_DIAG_QUARANTINE_READ_ONLY,
    POLICY_DIAG_VERSION_DOWNGRADE, PayloadEncoding, SaveCodec, SaveSlotManager, SlotPreview,
    compute_content_digest, evaluate_slot_directory_mod_policy, evaluate_slot_mod_policy,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineTestSave {
    chapter: String,
    turn: u64,
    score: u32,
}

fn sample_hash(seed: u8) -> [u8; 32] {
    *blake3::hash(&[seed, seed.wrapping_mul(37), 0xA5]).as_bytes()
}

fn mod_entry(id: &str, version: &str, seed: u8) -> ModFingerprintEntry {
    ModFingerprintEntry::new(id, version, sample_hash(seed)).expect("valid mod entry")
}

fn sample_preview(label: &str, ticks: u64) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("region"), String::from("bastion"));
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 1_736_000_000,
        tags,
    }
}

fn write_modded_slot(
    manager: &mut SaveSlotManager,
    slot_name: &str,
    save: &QuarantineTestSave,
    stack: &ModStackFingerprint,
) {
    let codec = SaveCodec::<QuarantineTestSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    manager
        .save_slot_with_mod_fingerprint(
            slot_name,
            &codec,
            save,
            &sample_preview(slot_name, save.turn * 60),
            stack,
        )
        .expect("write modded slot");
}

#[test]
fn quarantine_from_policy_report_and_restore_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let mut manager = SaveSlotManager::new(tmp.path()).expect("manager");
    let store = ModQuarantineStore::for_save_root(tmp.path());

    let runtime = ModStackFingerprint::new(
        vec![
            mod_entry("core.engine", "1.0.0", 1),
            mod_entry("mod.combat", "1.0.0", 2),
        ],
        sample_hash(100),
    )
    .expect("runtime stack");

    let downgraded_stack = ModStackFingerprint::new(
        vec![
            mod_entry("core.engine", "1.0.0", 1),
            mod_entry("mod.combat", "2.0.0", 2),
        ],
        sample_hash(101),
    )
    .expect("downgraded stack");

    let drifted_stack = ModStackFingerprint::new(
        vec![
            mod_entry("core.engine", "1.0.0", 1),
            mod_entry("mod.combat", "1.0.0", 99),
        ],
        sample_hash(102),
    )
    .expect("drifted stack");

    let save_ok = QuarantineTestSave {
        chapter: String::from("prologue"),
        turn: 10,
        score: 500,
    };
    let save_downgraded = QuarantineTestSave {
        chapter: String::from("citadel"),
        turn: 42,
        score: 9_001,
    };
    let save_drifted = QuarantineTestSave {
        chapter: String::from("vault"),
        turn: 77,
        score: 12_345,
    };

    write_modded_slot(&mut manager, "slot_compatible", &save_ok, &runtime);
    write_modded_slot(
        &mut manager,
        "slot_downgraded",
        &save_downgraded,
        &downgraded_stack,
    );
    write_modded_slot(&mut manager, "slot_drifted", &save_drifted, &drifted_stack);

    let orig_downgraded_bytes =
        fs::read(store.slot_path("slot_downgraded").expect("slot path")).expect("read downgraded");
    let orig_drifted_bytes =
        fs::read(store.slot_path("slot_drifted").expect("slot path")).expect("read drifted");

    let policy_report = evaluate_slot_directory_mod_policy(
        tmp.path(),
        Some(&runtime),
        &ModSavePolicyConfig::strict(),
    )
    .expect("policy report");

    let batch = store
        .quarantine_from_policy_report(&policy_report, 100, true)
        .expect("batch quarantine");

    assert_eq!(batch.quarantined_entries.len(), 2);
    assert!(batch.skipped_slots.contains("slot_compatible"));
    assert!(store.slot_path("slot_compatible").expect("path").exists());
    assert!(!store.slot_path("slot_downgraded").expect("path").exists());
    assert!(!store.slot_path("slot_drifted").expect("path").exists());

    let catalog = store.load_catalog().expect("load catalog");
    assert_eq!(catalog.total_entries, 2);
    assert_eq!(catalog.active_quarantined_count, 2);
    assert_eq!(catalog.hard_blocked_count, 2);
    assert_eq!(catalog.catalog_digest_hex, batch.catalog_digest_hex);

    // Filter by reason code and mod id.
    let by_downgrade = store
        .list_entries(
            &ModQuarantineFilter::default()
                .with_reason_code(POLICY_DIAG_VERSION_DOWNGRADE)
                .with_mod_id("mod.combat"),
        )
        .expect("filter downgrade");
    assert_eq!(by_downgrade.total_entries, 1);
    let downgraded_entry = by_downgrade
        .entries
        .values()
        .next()
        .expect("downgraded entry");
    assert_eq!(downgraded_entry.slot_name, "slot_downgraded");
    assert_eq!(
        downgraded_entry.original_byte_len,
        orig_downgraded_bytes.len()
    );
    assert!(downgraded_entry.downgraded_mods.contains("mod.combat"));

    let by_drift = store
        .list_entries(
            &ModQuarantineFilter::default().with_reason_code(POLICY_DIAG_MANIFEST_HASH_DRIFT),
        )
        .expect("filter drift");
    assert_eq!(by_drift.total_entries, 1);
    let drifted_entry = by_drift.entries.values().next().expect("drifted entry");
    assert_eq!(drifted_entry.slot_name, "slot_drifted");
    assert_eq!(drifted_entry.original_byte_len, orig_drifted_bytes.len());

    // Restore downgraded slot back to original path and verify byte-for-byte + codec load.
    let restored = store
        .restore_entry(&downgraded_entry.entry_id, 101, false)
        .expect("restore downgraded");
    assert_eq!(restored.entry.status, ModQuarantineEntryStatus::Restored);
    assert_eq!(restored.entry.restored_at_sequence, Some(101));

    let restored_bytes =
        fs::read(store.slot_path("slot_downgraded").expect("slot path")).expect("read restored");
    assert_eq!(restored_bytes, orig_downgraded_bytes);

    let codec = SaveCodec::<QuarantineTestSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let loaded = manager
        .load_slot::<QuarantineTestSave>("slot_downgraded", &codec)
        .expect("load restored save");
    assert_eq!(loaded.loaded.data, save_downgraded);

    // Restoring the same entry a second time must fail cleanly.
    let second_restore = store
        .restore_entry(&downgraded_entry.entry_id, 102, false)
        .expect_err("cannot restore already restored entry");
    assert_eq!(
        second_restore.error_code(),
        "MOD_QUARANTINE_ENTRY_NOT_ACTIVE"
    );
}

#[test]
fn fault_injection_rolls_back_quarantine_and_restore_without_data_loss() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModQuarantineStore::for_save_root(tmp.path());

    let runtime =
        ModStackFingerprint::new(vec![mod_entry("core.base", "1.0.0", 1)], sample_hash(10))
            .expect("runtime");
    let saved = ModStackFingerprint::new(
        vec![
            mod_entry("core.base", "1.0.0", 1),
            mod_entry("mod.required", "1.0.0", 2),
        ],
        sample_hash(11),
    )
    .expect("saved");

    let mut cfg = ModSavePolicyConfig::soft_degrade_missing();
    cfg.protected_mod_ids.insert(String::from("mod.required"));
    let eval =
        evaluate_slot_mod_policy("slot_fault", Some(&saved), Some(&runtime), &cfg).expect("eval");
    assert_eq!(eval.decision, ModSaveOpenDecision::BlockAndQuarantine);

    let slot_path = store.slot_path("slot_fault").expect("slot path");
    let original_payload = b"UBND_ORIGINAL_SLOT_BYTES_FOR_FAULT_INJECTION";
    fs::write(&slot_path, original_payload).expect("write original slot");

    // Test all three auto-rollback fault points on quarantine.
    for fault in [
        ModQuarantineFaultInjection::BeforeTargetWrite,
        ModQuarantineFaultInjection::AfterTargetWriteBeforeCommit,
        ModQuarantineFaultInjection::PostWriteVerificationFailure,
    ] {
        let err = store
            .quarantine_slot_from_evaluation_with_fault(&eval, 10, true, fault)
            .expect_err("fault must trigger rollback");
        match err {
            ModQuarantineError::RolledBack {
                operation,
                slot_name,
                journal_path,
                ..
            } => {
                assert_eq!(operation, ModQuarantineOperation::Quarantine);
                assert_eq!(slot_name, "slot_fault");
                let journal_text = fs::read_to_string(&journal_path).expect("read journal");
                let journal = ModQuarantineRecoveryJournal::from_ron_str(&journal_text, "journal")
                    .expect("parse journal");
                assert_eq!(journal.state, ModQuarantineJournalState::RolledBack);
                assert!(journal.failure_reason.is_some());
            }
            other => panic!("expected RolledBack error, got {other:?}"),
        }

        // Source slot remains untouched and catalog remains empty.
        assert_eq!(fs::read(&slot_path).expect("read slot"), original_payload);
        assert!(store.load_catalog().expect("catalog").is_empty());
    }

    // Now succeed quarantine, then test restore conflict + restore fault rollback with overwrite.
    let qtx = store
        .quarantine_slot_from_evaluation(&eval, 20, true)
        .expect("quarantine succeeds");
    assert!(!slot_path.exists());

    // Write a newer replacement file at original slot path.
    let existing_replacement = b"UBND_NEWER_SLOT_SHOULD_SURVIVE_FAILED_RESTORE";
    fs::write(&slot_path, existing_replacement).expect("write replacement");

    // Without overwrite_existing, restore must fail with conflict.
    let conflict = store
        .restore_entry(&qtx.entry.entry_id, 21, false)
        .expect_err("conflict expected");
    assert_eq!(
        conflict.error_code(),
        "MOD_QUARANTINE_RESTORE_TARGET_CONFLICT"
    );

    // With overwrite_existing = true and fault injection, previous target AND quarantined payload must survive!
    for fault in [
        ModQuarantineFaultInjection::BeforeTargetWrite,
        ModQuarantineFaultInjection::AfterTargetWriteBeforeCommit,
        ModQuarantineFaultInjection::PostWriteVerificationFailure,
    ] {
        let err = store
            .restore_entry_with_fault(&qtx.entry.entry_id, 22, true, fault)
            .expect_err("restore fault must roll back");
        assert_eq!(err.error_code(), "MOD_QUARANTINE_ROLLED_BACK");

        assert_eq!(
            fs::read(&slot_path).expect("read preserved replacement"),
            existing_replacement
        );
        assert_eq!(
            fs::read(&qtx.destination_path).expect("read preserved quarantine payload"),
            original_payload
        );
        let catalog = store.load_catalog().expect("catalog");
        assert_eq!(
            catalog.entries[&qtx.entry.entry_id].status,
            ModQuarantineEntryStatus::Quarantined
        );
    }
}

#[test]
fn simulated_crash_and_idempotent_journal_recovery() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModQuarantineStore::for_save_root(tmp.path());

    let runtime =
        ModStackFingerprint::new(vec![mod_entry("core.base", "1.0.0", 1)], sample_hash(10))
            .expect("runtime");
    let saved = ModStackFingerprint::new(
        vec![
            mod_entry("core.base", "1.0.0", 1),
            mod_entry("mod.story", "1.0.0", 2),
        ],
        sample_hash(11),
    )
    .expect("saved");

    let eval = evaluate_slot_mod_policy(
        "slot_crash",
        Some(&saved),
        Some(&runtime),
        &ModSavePolicyConfig::quarantine_read_only(),
    )
    .expect("eval");
    assert_eq!(eval.decision, ModSaveOpenDecision::OpenQuarantineReadOnly);

    let slot_path = store.slot_path("slot_crash").expect("slot path");
    let original_bytes = b"UBND_CRASH_RECOVERY_GOLDEN_BYTES";
    fs::write(&slot_path, original_bytes).expect("write slot");

    let crash_err = store
        .quarantine_slot_from_evaluation_with_fault(
            &eval,
            30,
            true,
            ModQuarantineFaultInjection::CrashAfterTargetWriteBeforeCommit,
        )
        .expect_err("crash expected");

    let (entry_id, journal_path) = match crash_err {
        ModQuarantineError::CrashSimulated {
            operation,
            entry_id,
            journal_path,
            ..
        } => {
            assert_eq!(operation, ModQuarantineOperation::Quarantine);
            (entry_id, journal_path)
        }
        other => panic!("expected CrashSimulated, got {other:?}"),
    };

    // Simulate that the source file was even deleted or corrupted before crash recovery runs.
    fs::write(&slot_path, b"CORRUPTED_BEFORE_RECOVERY").expect("corrupt source");
    assert!(
        store
            .entry_payload_path(&entry_id)
            .expect("payload path")
            .exists()
    );

    // First crash recovery pass restores original slot and removes partial quarantine file.
    let reports_first = store
        .recover_all_pending_journals()
        .expect("first recovery pass");
    assert_eq!(reports_first.len(), 1);
    assert_eq!(
        reports_first[0].outcome,
        ModQuarantineRecoveryOutcome::RolledBackToOriginal
    );
    assert_eq!(fs::read(&slot_path).expect("restored slot"), original_bytes);
    assert!(
        !store
            .entry_payload_path(&entry_id)
            .expect("payload path")
            .exists()
    );
    assert!(store.load_catalog().expect("catalog").is_empty());

    let journal_after_first = fs::read_to_string(&journal_path).expect("journal after first");
    let parsed_journal =
        ModQuarantineRecoveryJournal::from_ron_str(&journal_after_first, "journal")
            .expect("parse journal");
    assert_eq!(parsed_journal.state, ModQuarantineJournalState::RolledBack);

    // Second crash recovery pass must be strictly idempotent.
    let reports_second = store
        .recover_all_pending_journals()
        .expect("second recovery pass");
    assert_eq!(reports_second, reports_first);
    let journal_after_second = fs::read_to_string(&journal_path).expect("journal after second");
    assert_eq!(journal_after_second, journal_after_first);

    // Now commit quarantine cleanly and verify recovery on a Committed journal returns AlreadyCommitted.
    let qtx = store
        .quarantine_slot_from_evaluation(&eval, 31, true)
        .expect("commit quarantine");
    let committed_recovery = store
        .recover_from_journal(&qtx.journal_path)
        .expect("recover committed journal");
    assert_eq!(
        committed_recovery.outcome,
        ModQuarantineRecoveryOutcome::AlreadyCommitted
    );
    assert_eq!(
        committed_recovery.verified_digest_hex,
        qtx.entry.content_digest_hex
    );

    // Also test crash during Restore with existing target overwrite and idempotent recovery.
    let prev_target_bytes = b"UBND_EXISTING_TARGET_BEFORE_RESTORE_CRASH";
    fs::write(&slot_path, prev_target_bytes).expect("write existing target");
    let restore_crash = store
        .restore_entry_with_fault(
            &qtx.entry.entry_id,
            32,
            true,
            ModQuarantineFaultInjection::CrashAfterTargetWriteBeforeCommit,
        )
        .expect_err("restore crash expected");
    let restore_journal_path = match restore_crash {
        ModQuarantineError::CrashSimulated {
            operation,
            journal_path,
            ..
        } => {
            assert_eq!(operation, ModQuarantineOperation::Restore);
            journal_path
        }
        other => panic!("expected restore CrashSimulated, got {other:?}"),
    };

    let restore_recovery = store
        .recover_from_journal(std::path::Path::new(&restore_journal_path))
        .expect("recover restore crash");
    assert_eq!(
        restore_recovery.outcome,
        ModQuarantineRecoveryOutcome::RolledBackToOriginal
    );
    assert_eq!(
        fs::read(&slot_path).expect("previous target restored"),
        prev_target_bytes
    );
    assert_eq!(
        fs::read(&qtx.destination_path).expect("quarantined payload intact"),
        original_bytes
    );
}

#[test]
fn cross_input_order_and_buffer_reuse_byte_for_byte_determinism() {
    let tmp_a = TempDir::new().expect("tempdir a");
    let tmp_b = TempDir::new().expect("tempdir b");
    let store_a = ModQuarantineStore::for_save_root(tmp_a.path());
    let store_b = ModQuarantineStore::for_save_root(tmp_b.path());

    let runtime =
        ModStackFingerprint::new(vec![mod_entry("core.base", "1.0.0", 1)], sample_hash(10))
            .expect("runtime");

    let saved_1 = ModStackFingerprint::new(
        vec![
            mod_entry("core.base", "1.0.0", 1),
            mod_entry("mod.alpha", "1.0.0", 2),
        ],
        sample_hash(11),
    )
    .expect("saved 1");
    let saved_2 = ModStackFingerprint::new(
        vec![
            mod_entry("core.base", "1.0.0", 1),
            mod_entry("mod.zeta", "2.0.0", 3),
        ],
        sample_hash(12),
    )
    .expect("saved 2");

    let mut strict_cfg = ModSavePolicyConfig::soft_degrade_missing();
    strict_cfg
        .protected_mod_ids
        .insert(String::from("mod.alpha"));
    let eval_1 = evaluate_slot_mod_policy("slot_a", Some(&saved_1), Some(&runtime), &strict_cfg)
        .expect("eval 1");
    let eval_2 = evaluate_slot_mod_policy(
        "slot_z",
        Some(&saved_2),
        Some(&runtime),
        &ModSavePolicyConfig::quarantine_read_only(),
    )
    .expect("eval 2");

    for dir in [tmp_a.path(), tmp_b.path()] {
        fs::write(dir.join("slot_a.ubnd"), b"PAYLOAD_A_DETERMINISTIC").expect("write a");
        fs::write(dir.join("slot_z.ubnd"), b"PAYLOAD_Z_DETERMINISTIC").expect("write z");
    }

    let report_a = store_a
        .quarantine_from_evaluations(&[eval_1.clone(), eval_2.clone()], 50, true)
        .expect("quarantine order A");
    let report_b = store_b
        .quarantine_from_evaluations(&[eval_2, eval_1], 50, true)
        .expect("quarantine order B");

    assert_eq!(report_a.catalog_digest_hex, report_b.catalog_digest_hex);

    let catalog_a = store_a.load_catalog().expect("catalog a");
    let catalog_b = store_b.load_catalog().expect("catalog b");
    assert_eq!(catalog_a, catalog_b);
    assert_eq!(catalog_a.read_only_openable_count, 1);
    assert_eq!(catalog_a.hard_blocked_count, 1);

    // Canonical LF RON & JSON byte-for-byte equality across input orders.
    let ron_a = catalog_a.to_canonical_ron().expect("ron a");
    let ron_b = catalog_b.to_canonical_ron().expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));

    let roundtrip_catalog =
        ModQuarantineCatalog::from_ron_str(&ron_a, "roundtrip_catalog").expect("roundtrip");
    assert_eq!(roundtrip_catalog, catalog_a);

    let json_a = catalog_a.to_canonical_json().expect("json a");
    let json_b = catalog_b.to_canonical_json().expect("json b");
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));
    assert!(json_a.contains(POLICY_DIAG_PROTECTED_MOD_MISSING));
    assert!(json_a.contains(POLICY_DIAG_QUARANTINE_READ_ONLY));

    // Reusable buffer *_into determinism (pre-filled with stale garbage).
    let mut ron_buf = String::from("STALE_DIRTY_BUFFER_DATA\r\n");
    catalog_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron_into 1");
    assert_eq!(ron_buf, ron_a);
    catalog_b
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron_into 2");
    assert_eq!(ron_buf, ron_a);

    let mut json_buf = String::from("{\"stale\": true}\r\n");
    catalog_a
        .to_canonical_json_into(&mut json_buf)
        .expect("json_into 1");
    assert_eq!(json_buf, json_a);
    catalog_b
        .to_canonical_json_into(&mut json_buf)
        .expect("json_into 2");
    assert_eq!(json_buf, json_a);

    // Entry-level RON/JSON roundtrip & *_into buffer reuse.
    let first_entry = catalog_a.entries.values().next().expect("first entry");
    let entry_ron = first_entry.to_canonical_ron().expect("entry ron");
    let parsed_entry = ModQuarantineEntry::from_ron_str(&entry_ron, "entry").expect("parse entry");
    assert_eq!(&parsed_entry, first_entry);
    let mut entry_json_buf = String::from("dirty");
    first_entry
        .to_canonical_json_into(&mut entry_json_buf)
        .expect("entry json into");
    assert_eq!(
        entry_json_buf,
        first_entry.to_canonical_json().expect("entry json")
    );
    assert!(!entry_json_buf.contains('\r'));

    // Prune policy with max_retained_entries + include_restored.
    let second_id = catalog_a.entries.keys().nth(1).expect("second id").clone();
    store_a
        .restore_entry(&second_id, 60, false)
        .expect("restore second");
    let prune_report = store_a
        .prune_expired(&ModQuarantinePrunePolicy {
            prune_before_sequence: None,
            include_restored: true,
            max_retained_entries: Some(1),
        })
        .expect("prune restored");
    assert!(prune_report.pruned_entry_ids.contains(&second_id));
    assert_eq!(prune_report.retained_entry_count, 1);

    // Verify digest helper consistency on remaining entry.
    let after_prune = store_a.load_catalog().expect("catalog after prune");
    let remaining = after_prune.entries.values().next().expect("remaining");
    let disk_bytes = fs::read(
        store_a
            .entry_payload_path(&remaining.entry_id)
            .expect("payload path"),
    )
    .expect("read remaining payload");
    let expected_raw_digest = compute_content_digest(&disk_bytes);
    assert_eq!(expected_raw_digest.len(), 32);
}
