use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18nLocaleCatalogDeltaApprovalOptions, I18nLocaleCatalogDeltaAuditStatus,
    I18nLocaleCatalogDeltaOpKind, I18nLocaleCatalogDeltaPatchDiffChangeKind,
    I18nLocaleCatalogDeltaPatchFaultInjection, I18nLocaleCatalogDeltaPatchRecoverySource,
    I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStore,
    I18nLocaleCatalogDeltaPatchStoreConfig, I18nLocaleCatalogDeltaPatchStoreError,
    I18nLocaleCatalogSnapshot, I18nLocaleMessageProtectionPolicy, I18nLocaleMessageRecord,
    I18nLocaleMessageStatus, I18nLocalePlaceholderType, I18nLocalePluralCategory,
    apply_i18n_locale_catalog_delta_patch_to_catalog,
    apply_i18n_locale_catalog_delta_patch_to_catalog_with_options,
    diff_i18n_locale_catalog_delta_patch_snapshots,
    parse_i18n_locale_catalog_delta_patch_json_bytes,
    parse_i18n_locale_catalog_delta_patch_json_str,
    parse_i18n_locale_catalog_delta_patch_ron_bytes, parse_i18n_locale_catalog_delta_patch_ron_str,
    to_canonical_i18n_locale_catalog_delta_patch_json,
    to_canonical_i18n_locale_catalog_delta_patch_json_into,
    to_canonical_i18n_locale_catalog_delta_patch_ron,
    to_canonical_i18n_locale_catalog_delta_patch_ron_into,
};

fn msg(
    key: &str,
    default_text: &str,
    plurals: &[(I18nLocalePluralCategory, &str)],
    placeholders: &[(&str, I18nLocalePlaceholderType)],
    max_width: Option<u32>,
    status: I18nLocaleMessageStatus,
    policy: I18nLocaleMessageProtectionPolicy,
) -> I18nLocaleMessageRecord {
    I18nLocaleMessageRecord::new(
        key,
        default_text,
        plurals
            .iter()
            .map(|&(cat, text)| (cat, text.to_owned()))
            .collect(),
        placeholders
            .iter()
            .map(|&(name, ty)| (name.to_owned(), ty))
            .collect(),
        max_width,
        status,
        policy,
        "integration test",
    )
    .expect("valid message record")
}

fn make_base_catalog() -> I18nLocaleCatalogSnapshot {
    I18nLocaleCatalogSnapshot::new(
        1,
        "core-ui-v1",
        "en-US",
        "en",
        [
            msg(
                "ui.greeting",
                "Hello, {name}!",
                &[],
                &[("name", I18nLocalePlaceholderType::String)],
                Some(64),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "hud.relic_count",
                "{count} relics left",
                &[
                    (I18nLocalePluralCategory::One, "{count} relic left"),
                    (I18nLocalePluralCategory::Other, "{count} relics left"),
                ],
                &[("count", I18nLocalePlaceholderType::Integer)],
                Some(48),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "legal.brand_title",
                "Unbound Engine",
                &[],
                &[],
                Some(32),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::Immutable,
            ),
        ],
    )
    .expect("base catalog")
}

fn make_target_v2() -> I18nLocaleCatalogSnapshot {
    I18nLocaleCatalogSnapshot::new(
        2,
        "core-ui-v2",
        "en-US",
        "en",
        [
            msg(
                "ui.greeting",
                "Hello, {name}!",
                &[],
                &[("name", I18nLocalePlaceholderType::String)],
                Some(64),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "hud.relic_count",
                "{count} ancient relics remaining",
                &[
                    (
                        I18nLocalePluralCategory::Zero,
                        "No ancient relics ({count})",
                    ),
                    (
                        I18nLocalePluralCategory::One,
                        "{count} ancient relic remaining",
                    ),
                    (
                        I18nLocalePluralCategory::Other,
                        "{count} ancient relics remaining",
                    ),
                ],
                &[("count", I18nLocalePlaceholderType::Integer)],
                Some(48),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "legal.brand_title",
                "Unbound Engine",
                &[],
                &[],
                Some(32),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::Immutable,
            ),
            msg(
                "ui.confirm_exit",
                "Leave the expedition?",
                &[],
                &[],
                Some(40),
                I18nLocaleMessageStatus::Draft,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
        ],
    )
    .expect("target v2 catalog")
}

fn make_target_v3() -> I18nLocaleCatalogSnapshot {
    I18nLocaleCatalogSnapshot::new(
        3,
        "core-ui-v3",
        "en-US",
        "en",
        [
            msg(
                "ui.greeting",
                "Welcome back, {name}!",
                &[],
                &[("name", I18nLocalePlaceholderType::String)],
                Some(64),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "hud.relic_count",
                "{count} ancient relics remaining",
                &[
                    (
                        I18nLocalePluralCategory::Zero,
                        "No ancient relics ({count})",
                    ),
                    (
                        I18nLocalePluralCategory::One,
                        "{count} ancient relic remaining",
                    ),
                    (
                        I18nLocalePluralCategory::Other,
                        "{count} ancient relics remaining",
                    ),
                ],
                &[("count", I18nLocalePlaceholderType::Integer)],
                Some(48),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "legal.brand_title",
                "Unbound Engine",
                &[],
                &[],
                Some(32),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::Immutable,
            ),
        ],
    )
    .expect("target v3 catalog")
}

#[test]
fn e2e_atomic_save_load_apply_and_lookup_by_patch_id_and_seq() {
    let temp = TempDir::new().expect("temp dir");
    let store = I18nLocaleCatalogDeltaPatchStore::open(temp.path()).expect("open store");
    assert_eq!(store.load_active().expect("empty active"), None);

    let base = make_base_catalog();
    let v2 = make_target_v2();
    let v3 = make_target_v3();

    let p1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        1,
        "loc-patch-001",
        BTreeSet::from([String::from("persist-297")]),
        BTreeMap::from([(String::from("author"), String::from("loc-pipeline"))]),
    )
    .expect("plan p1");
    assert_eq!(p1.stats.messages_added, 1);
    assert_eq!(p1.stats.messages_modified, 1);
    assert_eq!(p1.stats.messages_removed, 0);
    assert_eq!(
        p1.preflight_audit.status,
        I18nLocaleCatalogDeltaAuditStatus::Clean
    );

    let r1 = store.save_snapshot(&p1).expect("save p1");
    assert_eq!(r1.snapshot_seq, 1);
    assert_eq!(r1.patch_id, "loc-patch-001");
    assert!(r1.bytes_written > 0);
    assert_eq!(r1.payload_blake3_hex, p1.payload_blake3_hex);
    assert_eq!(r1.content_blake3_hex, p1.content_blake3_hex);
    assert!(r1.pruned_sequences.is_empty());

    let applied_v2 = store
        .apply_active_to_catalog_snapshot(&base, 2)
        .expect("apply active p1");
    assert_eq!(applied_v2.catalog_blake3_hex, v2.catalog_blake3_hex);
    assert_eq!(applied_v2.entries, v2.entries);

    let p2 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &applied_v2,
        &v3,
        2,
        2,
        "loc-patch-002",
        BTreeSet::from([String::from("persist-297"), String::from("wave-2")]),
        BTreeMap::from([(String::from("author"), String::from("loc-pipeline"))]),
    )
    .expect("plan p2");
    assert_eq!(p2.stats.messages_modified, 1);
    assert_eq!(p2.stats.messages_removed, 1);

    let r2 = store.save_snapshot(&p2).expect("save p2");
    assert_eq!(r2.snapshot_seq, 2);
    assert!(store.active_backup_path().exists());

    assert_eq!(store.load_active().expect("load active"), Some(p2.clone()));
    assert_eq!(
        store.load_history_sequence(1).expect("load history seq 1"),
        p1
    );
    assert_eq!(
        store
            .load_by_patch_id("loc-patch-001")
            .expect("load by patch_id 1"),
        p1
    );
    assert_eq!(
        store
            .load_by_patch_id("loc-patch-002")
            .expect("load by patch_id 2"),
        p2
    );

    let applied_v3 = store
        .apply_active_to_catalog_snapshot(&applied_v2, 3)
        .expect("apply active p2");
    assert_eq!(applied_v3.catalog_blake3_hex, v3.catalog_blake3_hex);
    assert_eq!(applied_v3.entries, v3.entries);

    let history = store.list_history().expect("list history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].snapshot_seq, 1);
    assert_eq!(history[1].snapshot_seq, 2);
}

#[test]
fn e2e_precondition_and_contract_validation_without_disk_pollution() {
    let temp = TempDir::new().expect("temp dir");
    let store = I18nLocaleCatalogDeltaPatchStore::open(temp.path()).expect("open store");
    let base = make_base_catalog();
    let v2 = make_target_v2();

    let p1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        1,
        "loc-patch-001",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan p1");
    store.save_snapshot(&p1).expect("save p1");
    let baseline_bytes = fs::read(store.active_path()).expect("read active baseline");

    // 1. Non-monotonic sequence rejected without modifying disk.
    let non_mono = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        2,
        "loc-patch-non-mono",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan non_mono");
    assert!(matches!(
        store.save_snapshot(&non_mono),
        Err(
            I18nLocaleCatalogDeltaPatchStoreError::NonMonotonicSequence {
                current: 1,
                proposed: 1,
            }
        )
    ));

    // 2. Duplicate patch_id rejected without modifying disk.
    let dup_id = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        2,
        2,
        "loc-patch-001",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan dup_id");
    assert!(matches!(
        store.save_snapshot(&dup_id),
        Err(I18nLocaleCatalogDeltaPatchStoreError::DuplicatePatchId {
            existing_sequence: 1,
            ..
        })
    ));

    // 3. Base digest & locale preconditions fail cleanly during apply.
    let wrong_locale_catalog = I18nLocaleCatalogSnapshot::new(1, "core-ui-v1", "ja-JP", "ja", [])
        .expect("wrong locale catalog");
    assert!(matches!(
        apply_i18n_locale_catalog_delta_patch_to_catalog(&wrong_locale_catalog, &p1, 2),
        Err(I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict { .. })
    ));

    let wrong_digest_catalog = I18nLocaleCatalogSnapshot::new(1, "core-ui-v1", "en-US", "en", [])
        .expect("empty en-US catalog");
    assert!(matches!(
        apply_i18n_locale_catalog_delta_patch_to_catalog(&wrong_digest_catalog, &p1, 2),
        Err(
            I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                field: "base_catalog_blake3_hex",
                ..
            }
        )
    ));

    // 4. Locked message mutation & placeholder type drift blocked unless explicitly approved.
    let gated_target = I18nLocaleCatalogSnapshot::new(
        2,
        "core-ui-gated",
        "en-US",
        "en",
        [
            msg(
                "ui.greeting",
                "Hello, {name}!",
                &[],
                &[("name", I18nLocalePlaceholderType::Integer)],
                Some(64),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "hud.relic_count",
                "{count} relics left",
                &[
                    (I18nLocalePluralCategory::One, "{count} relic left"),
                    (I18nLocalePluralCategory::Other, "{count} relics left"),
                ],
                &[("count", I18nLocalePlaceholderType::Integer)],
                Some(48),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "legal.brand_title",
                "Unbound Engine Pro",
                &[],
                &[],
                Some(32),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::Immutable,
            ),
        ],
    )
    .expect("gated target");

    let gated_patch = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &gated_target,
        2,
        2,
        "loc-patch-gated",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("gated patch");
    assert_eq!(gated_patch.stats.locked_messages_modified, 1);
    assert_eq!(gated_patch.stats.placeholder_type_drifts, 1);
    assert_eq!(
        gated_patch.preflight_audit.status,
        I18nLocaleCatalogDeltaAuditStatus::Warning
    );

    assert!(matches!(
        apply_i18n_locale_catalog_delta_patch_to_catalog(&base, &gated_patch, 2),
        Err(I18nLocaleCatalogDeltaPatchStoreError::LockedMessageMutationUnapproved { .. })
    ));

    let locked_only =
        I18nLocaleCatalogDeltaApprovalOptions::with_approved_locked_messages(["legal.brand_title"]);
    assert!(matches!(
        apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
            &base,
            &gated_patch,
            2,
            &locked_only,
        ),
        Err(I18nLocaleCatalogDeltaPatchStoreError::PlaceholderTypeDrift { .. })
    ));

    let mut both = locked_only;
    both.approved_placeholder_drift_keys
        .insert(String::from("ui.greeting"));
    let applied = apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
        &base,
        &gated_patch,
        2,
        &both,
    )
    .expect("both approvals allow apply");
    assert_eq!(applied.catalog_blake3_hex, gated_target.catalog_blake3_hex);

    // Active file bytes on disk remain untouched after all rejected operations.
    let after_bytes = fs::read(store.active_path()).expect("read active after rejections");
    assert_eq!(after_bytes, baseline_bytes);
}

#[test]
fn e2e_fault_injection_rollback_and_multi_tier_quarantine_recovery() {
    let temp = TempDir::new().expect("temp dir");
    let store = I18nLocaleCatalogDeltaPatchStore::open(temp.path()).expect("open store");
    let base = make_base_catalog();
    let v2 = make_target_v2();
    let v3 = make_target_v3();

    let p1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        1,
        "loc-fault-001",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p1");
    store.save_snapshot(&p1).expect("save p1");

    let p2 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &v2,
        &v3,
        2,
        2,
        "loc-fault-002",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p2");
    store.save_snapshot(&p2).expect("save p2");

    let p3 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v3,
        3,
        3,
        "loc-fault-003",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p3");

    // 1. FailBeforeReplace rolls back cleanly without affecting active seq 2.
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            I18nLocaleCatalogDeltaPatchFaultInjection::FailBeforeReplace,
        ),
        Err(I18nLocaleCatalogDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.load_active().expect("active intact"),
        Some(p2.clone())
    );

    // 2. FailDuringReplaceRollback restores active seq 2 cleanly.
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            I18nLocaleCatalogDeltaPatchFaultInjection::FailDuringReplaceRollback,
        ),
        Err(I18nLocaleCatalogDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active restored after replace fault"),
        Some(p2.clone())
    );

    // 3. SimulateHalfWriteCrash corrupts active; load_active_safe quarantines and heals from .bak.
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            I18nLocaleCatalogDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        ),
        Err(I18nLocaleCatalogDeltaPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    let safe = store.load_active_safe().expect("safe load self-heals");
    let rec = safe.recovery.expect("recovery report must be present");
    assert_eq!(
        rec.source,
        I18nLocaleCatalogDeltaPatchRecoverySource::BackupRestored
    );
    assert_eq!(rec.quarantined_files.len(), 1);
    assert!(rec.quarantined_files[0].quarantine_path.exists());
    assert_eq!(safe.snapshot, Some(p2.clone()));
    assert_eq!(store.load_active().expect("healed active"), Some(p2));

    // 4. Corrupt BOTH primary and .bak: strict recovery returns clear RecoveryFailed error,
    //    while load_active_safe falls back to the latest valid history snapshot.
    fs::write(store.active_path(), b"CORRUPTED_PRIMARY").expect("corrupt primary");
    fs::write(store.active_backup_path(), b"CORRUPTED_BACKUP").expect("corrupt backup");

    let strict_err = store
        .recover_from_backup_strict()
        .expect_err("strict recovery must fail when both primary and .bak are corrupted");
    assert!(matches!(
        strict_err,
        I18nLocaleCatalogDeltaPatchStoreError::RecoveryFailed {
            quarantined_count: 2,
            ..
        }
    ));

    let hist_rec = store
        .recover()
        .expect("recover falls back to latest valid history snapshot");
    assert_eq!(
        hist_rec.source,
        I18nLocaleCatalogDeltaPatchRecoverySource::HistoryRestored
    );
    assert_eq!(
        store
            .load_active()
            .expect("active restored from history")
            .as_ref()
            .map(|s| s.snapshot_seq),
        Some(3)
    );

    // 5. Corrupt primary, .bak, and clear history -> DegradedToEmpty.
    fs::write(store.active_path(), b"BROKEN_1").expect("corrupt primary again");
    fs::write(store.active_backup_path(), b"BROKEN_2").expect("corrupt backup again");
    fs::remove_dir_all(store.history_dir()).expect("remove history dir");

    let degraded = store.load_active_safe().expect("degraded safe load");
    assert_eq!(degraded.snapshot, None);
    assert_eq!(
        degraded.recovery.expect("degraded report").source,
        I18nLocaleCatalogDeltaPatchRecoverySource::DegradedToEmpty
    );
}

#[test]
fn e2e_history_ring_pruning_rollback_by_seq_and_patch_id_and_diff() {
    let temp = TempDir::new().expect("temp dir");
    let cfg = I18nLocaleCatalogDeltaPatchStoreConfig {
        max_history: 3,
        max_quarantine_files: 4,
    };
    let store = I18nLocaleCatalogDeltaPatchStore::open_with_config(temp.path(), cfg)
        .expect("open with config");
    let base = make_base_catalog();

    for seq in 1..=5_u64 {
        let mut entries = vec![
            msg(
                "ui.shared_banner",
                &format!("Banner rev {seq}"),
                &[],
                &[],
                Some(48),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            msg(
                "legal.brand_title",
                "Unbound Engine",
                &[],
                &[],
                Some(32),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::Immutable,
            ),
        ];
        if seq == 3 {
            entries.push(msg(
                "ui.only_in_seq3",
                "Temporary promo",
                &[],
                &[],
                Some(48),
                I18nLocaleMessageStatus::Draft,
                I18nLocaleMessageProtectionPolicy::Standard,
            ));
        }
        if seq == 5 {
            entries.push(msg(
                "ui.only_in_seq5",
                "Launch promo",
                &[],
                &[],
                Some(48),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ));
        }
        let target = I18nLocaleCatalogSnapshot::new(
            seq + 1,
            format!("core-ui-rev-{seq}"),
            "en-US",
            "en",
            entries,
        )
        .expect("target rev");
        let patch = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            seq,
            seq,
            format!("loc-ring-{seq:03}"),
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("plan rev patch");
        store.save_snapshot(&patch).expect("save rev patch");
    }

    // Bounded history ring pruned seq 1 and seq 2, keeping seq 3, 4, 5.
    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|h| h.snapshot_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);
    assert!(matches!(
        store.load_history_sequence(1),
        Err(I18nLocaleCatalogDeltaPatchStoreError::SnapshotNotFound { sequence: 1 })
    ));

    // Structured diff between seq 3 and seq 5.
    let diff = store.diff_sequences(3, 5).expect("diff 3 -> 5");
    assert_eq!(diff.from_seq, 3);
    assert_eq!(diff.to_seq, 5);
    assert!(!diff.is_empty());
    assert!(diff.message_delta_changes.iter().any(|e| {
        e.message_key == "ui.only_in_seq5"
            && e.change == I18nLocaleCatalogDeltaPatchDiffChangeKind::Added
            && e.to_op == Some(I18nLocaleCatalogDeltaOpKind::Add)
    }));
    assert!(diff.message_delta_changes.iter().any(|e| {
        e.message_key == "ui.shared_banner"
            && e.change == I18nLocaleCatalogDeltaPatchDiffChangeKind::Modified
    }));
    assert!(diff.message_delta_changes.iter().any(|e| {
        e.message_key == "ui.only_in_seq3"
            && e.change == I18nLocaleCatalogDeltaPatchDiffChangeKind::Removed
    }));

    let s3 = store.load_history_sequence(3).expect("load seq 3");
    let s5 = store.load_history_sequence(5).expect("load seq 5");
    let direct_diff =
        diff_i18n_locale_catalog_delta_patch_snapshots(&s3, &s5).expect("direct diff");
    assert_eq!(direct_diff, diff);

    // Rollback by sequence (to seq 4 as new seq 6).
    let rb_seq = store
        .rollback_to_sequence(4, 6, "loc-rollback-to-4")
        .expect("rollback to seq 4");
    assert_eq!(rb_seq.source_sequence, 4);
    assert_eq!(rb_seq.source_patch_id, "loc-ring-004");
    assert_eq!(rb_seq.new_sequence, 6);
    assert_eq!(rb_seq.new_patch_id, "loc-rollback-to-4");
    let active6 = store
        .load_active()
        .expect("load active 6")
        .expect("present");
    assert_eq!(active6.snapshot_seq, 6);
    assert_eq!(active6.target_catalog_id, "core-ui-rev-4");

    // Rollback by patch_id (to loc-ring-005 as new seq 7).
    let rb_id = store
        .rollback_to_patch_id("loc-ring-005", 7, "loc-rollback-to-5")
        .expect("rollback by patch_id");
    assert_eq!(rb_id.source_sequence, 5);
    assert_eq!(rb_id.source_patch_id, "loc-ring-005");
    assert_eq!(rb_id.new_sequence, 7);
    let active7 = store
        .load_active()
        .expect("load active 7")
        .expect("present");
    assert_eq!(active7.snapshot_seq, 7);
    assert_eq!(active7.target_catalog_id, "core-ui-rev-5");
}

#[test]
fn e2e_canonical_ron_json_roundtrip_into_buffers_and_tamper_rejection() {
    let base_a = make_base_catalog();
    let target_a = make_target_v2();

    // Reversed entry insertion order produces identical digests and canonical text.
    let mut rev_entries: Vec<I18nLocaleMessageRecord> =
        target_a.entries.values().cloned().collect();
    rev_entries.reverse();
    let target_b = I18nLocaleCatalogSnapshot::new(2, "core-ui-v2", "en-us", "en", rev_entries)
        .expect("reversed target");
    assert_eq!(base_a.locale, "en-US");
    assert_eq!(target_a.catalog_blake3_hex, target_b.catalog_blake3_hex);

    let p_a = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base_a,
        &target_a,
        1,
        1,
        "loc-det-001",
        BTreeSet::from([String::from("alpha"), String::from("beta")]),
        BTreeMap::from([(String::from("env"), String::from("ci"))]),
    )
    .expect("p_a");
    let p_b = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base_a,
        &target_b,
        1,
        1,
        "loc-det-001",
        BTreeSet::from([String::from("beta"), String::from("alpha")]),
        BTreeMap::from([(String::from("env"), String::from("ci"))]),
    )
    .expect("p_b");

    assert_eq!(p_a.payload_blake3_hex, p_b.payload_blake3_hex);
    assert_eq!(p_a.content_blake3_hex, p_b.content_blake3_hex);

    let ron_a = to_canonical_i18n_locale_catalog_delta_patch_ron(&p_a).expect("ron a");
    let ron_b = to_canonical_i18n_locale_catalog_delta_patch_ron(&p_b).expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains("\r\n"));
    assert!(ron_a.ends_with('\n'));

    let json_a = to_canonical_i18n_locale_catalog_delta_patch_json(&p_a).expect("json a");
    let json_b = to_canonical_i18n_locale_catalog_delta_patch_json(&p_b).expect("json b");
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains("\r\n"));
    assert!(json_a.ends_with('\n'));

    // *_into buffer reuse overwrites dirty buffer cleanly and matches byte-for-byte.
    let mut ron_buf = String::from("DIRTY_RON_PREFIX");
    to_canonical_i18n_locale_catalog_delta_patch_ron_into(&p_a, &mut ron_buf).expect("ron into");
    assert_eq!(ron_buf, ron_a);

    let mut json_buf = String::from("DIRTY_JSON_PREFIX");
    to_canonical_i18n_locale_catalog_delta_patch_json_into(&p_a, &mut json_buf).expect("json into");
    assert_eq!(json_buf, json_a);

    // Roundtrip str & bytes + CRLF tolerance.
    assert_eq!(
        parse_i18n_locale_catalog_delta_patch_ron_str(&ron_a, "ron_str").expect("ron str"),
        p_a
    );
    assert_eq!(
        parse_i18n_locale_catalog_delta_patch_ron_bytes(ron_a.as_bytes(), "ron_bytes")
            .expect("ron bytes"),
        p_a
    );
    let crlf_ron = ron_a.replace('\n', "\r\n");
    assert_eq!(
        parse_i18n_locale_catalog_delta_patch_ron_str(&crlf_ron, "crlf_ron").expect("crlf ron"),
        p_a
    );
    assert_eq!(
        parse_i18n_locale_catalog_delta_patch_json_str(&json_a, "json_str").expect("json str"),
        p_a
    );
    assert_eq!(
        parse_i18n_locale_catalog_delta_patch_json_bytes(json_a.as_bytes(), "json_bytes")
            .expect("json bytes"),
        p_a
    );

    // Unknown-field & float rejection.
    let ron_unknown = ron_a.replacen("(\n", "(\n    mystery_field: true,\n", 1);
    assert!(parse_i18n_locale_catalog_delta_patch_ron_str(&ron_unknown, "ron_unknown").is_err());

    let json_unknown = json_a.replacen("{\n", "{\n  \"mystery_field\": true,\n", 1);
    assert!(parse_i18n_locale_catalog_delta_patch_json_str(&json_unknown, "json_unknown").is_err());

    assert!(
        parse_i18n_locale_catalog_delta_patch_json_str(r#"{"schema_version": 1.25}"#, "json_float")
            .is_err()
    );

    // Payload tamper breaks dual-layer BLAKE3 verification.
    let tampered_ron = ron_a.replace("Leave the expedition?", "Leave the dungeon?");
    assert!(matches!(
        parse_i18n_locale_catalog_delta_patch_ron_str(&tampered_ron, "tampered"),
        Err(I18nLocaleCatalogDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}

#[test]
fn e2e_protection_policy_and_status_lifecycle_across_multiple_patches() {
    let temp = TempDir::new().expect("temp dir");
    let store = I18nLocaleCatalogDeltaPatchStore::open(temp.path()).expect("open store");
    let base = make_base_catalog();

    // Patch 1: add a draft price message with FixedDecimal placeholder.
    let mut entries_v1: Vec<I18nLocaleMessageRecord> = base.entries.values().cloned().collect();
    entries_v1.push(msg(
        "shop.bundle_price",
        "Costs {amount} credits",
        &[],
        &[("amount", I18nLocalePlaceholderType::FixedDecimal)],
        Some(40),
        I18nLocaleMessageStatus::Draft,
        I18nLocaleMessageProtectionPolicy::Standard,
    ));
    let cat1_expected =
        I18nLocaleCatalogSnapshot::new(2, "core-ui-shop-v1", "en-US", "en", entries_v1)
            .expect("cat1 expected");
    let p1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &cat1_expected,
        1,
        1,
        "loc-lifecycle-001",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p1");
    store.save_snapshot(&p1).expect("save p1");
    let cat1 = store
        .apply_active_to_catalog_snapshot(&base, 2)
        .expect("apply p1");
    assert_eq!(cat1.catalog_blake3_hex, cat1_expected.catalog_blake3_hex);
    assert_eq!(
        cat1.entries["shop.bundle_price"].status,
        I18nLocaleMessageStatus::Draft
    );

    // Patch 2: promote to Locked + LockContract protection.
    let mut entries_v2 = cat1.entries.clone();
    entries_v2.insert(
        String::from("shop.bundle_price"),
        msg(
            "shop.bundle_price",
            "Price: {amount} credits",
            &[],
            &[("amount", I18nLocalePlaceholderType::FixedDecimal)],
            Some(40),
            I18nLocaleMessageStatus::Locked,
            I18nLocaleMessageProtectionPolicy::LockContract,
        ),
    );
    let cat2_expected = I18nLocaleCatalogSnapshot::new(
        3,
        "core-ui-shop-v2",
        "en-US",
        "en",
        entries_v2.into_values(),
    )
    .expect("cat2 expected");
    let p2 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &cat1,
        &cat2_expected,
        2,
        2,
        "loc-lifecycle-002",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p2");
    store.save_snapshot(&p2).expect("save p2");
    let cat2 = store
        .apply_active_to_catalog_snapshot(&cat1, 3)
        .expect("apply p2");
    assert_eq!(cat2.catalog_blake3_hex, cat2_expected.catalog_blake3_hex);
    assert_eq!(
        cat2.entries["shop.bundle_price"].status,
        I18nLocaleMessageStatus::Locked
    );
    assert_eq!(
        cat2.entries["shop.bundle_price"].protection_policy,
        I18nLocaleMessageProtectionPolicy::LockContract
    );
}
