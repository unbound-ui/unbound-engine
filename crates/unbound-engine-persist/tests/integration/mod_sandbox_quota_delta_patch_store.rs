use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    ModSandboxQuotaCatalogSnapshot, ModSandboxQuotaDeltaApprovalOptions,
    ModSandboxQuotaDeltaAuditStatus, ModSandboxQuotaDeltaOpKind,
    ModSandboxQuotaDeltaPatchDiffChangeKind, ModSandboxQuotaDeltaPatchFaultInjection,
    ModSandboxQuotaDeltaPatchRecoverySource, ModSandboxQuotaDeltaPatchSnapshot,
    ModSandboxQuotaDeltaPatchStore, ModSandboxQuotaDeltaPatchStoreConfig,
    ModSandboxQuotaDeltaPatchStoreError, ModSandboxQuotaEntry, ModSandboxQuotaHardCeiling,
    ModSandboxQuotaLimits, ModSandboxQuotaLockPolicy, ModSandboxQuotaTier,
    apply_mod_sandbox_quota_delta_patch_to_catalog,
    apply_mod_sandbox_quota_delta_patch_to_catalog_with_options,
    diff_mod_sandbox_quota_delta_patch_snapshots, parse_mod_sandbox_quota_delta_patch_json_bytes,
    parse_mod_sandbox_quota_delta_patch_json_str, parse_mod_sandbox_quota_delta_patch_ron_bytes,
    parse_mod_sandbox_quota_delta_patch_ron_str, to_canonical_mod_sandbox_quota_delta_patch_json,
    to_canonical_mod_sandbox_quota_delta_patch_json_into,
    to_canonical_mod_sandbox_quota_delta_patch_ron,
    to_canonical_mod_sandbox_quota_delta_patch_ron_into,
};

fn quota_entry(
    mod_id: &str,
    tier: ModSandboxQuotaTier,
    limits: ModSandboxQuotaLimits,
    lock_policy: ModSandboxQuotaLockPolicy,
) -> ModSandboxQuotaEntry {
    ModSandboxQuotaEntry::new(
        mod_id,
        tier,
        limits,
        lock_policy,
        BTreeSet::from([String::from("assets"), String::from("scripts")]),
        BTreeSet::from([String::from("dll"), String::from("exe"), String::from("so")]),
        "integration test quota",
    )
    .expect("valid quota entry")
}

fn make_base_catalog() -> ModSandboxQuotaCatalogSnapshot {
    ModSandboxQuotaCatalogSnapshot::new(
        1,
        "sandbox-profile-v1",
        [
            quota_entry(
                "gameplay.balance",
                ModSandboxQuotaTier::Standard,
                ModSandboxQuotaLimits::standard_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "ui.hud",
                ModSandboxQuotaTier::Standard,
                ModSandboxQuotaLimits::standard_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "security.core",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Immutable,
            ),
        ],
    )
    .expect("base catalog")
}

fn make_target_v2() -> ModSandboxQuotaCatalogSnapshot {
    let mut tighter = ModSandboxQuotaLimits::standard_preset();
    tighter.max_memory_bytes = 128 * 1024 * 1024;
    tighter.max_cpu_budget_us = 40_000;
    tighter.max_frame_slice_us = 3_000;
    tighter.max_file_handles = 64;

    ModSandboxQuotaCatalogSnapshot::new(
        2,
        "sandbox-profile-v2",
        [
            quota_entry(
                "gameplay.balance",
                ModSandboxQuotaTier::Standard,
                tighter,
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "ui.hud",
                ModSandboxQuotaTier::Standard,
                ModSandboxQuotaLimits::standard_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "security.core",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Immutable,
            ),
            quota_entry(
                "audio.ambient",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
        ],
    )
    .expect("target v2 catalog")
}

fn make_target_v3() -> ModSandboxQuotaCatalogSnapshot {
    let mut tighter = ModSandboxQuotaLimits::standard_preset();
    tighter.max_memory_bytes = 128 * 1024 * 1024;
    tighter.max_cpu_budget_us = 40_000;
    tighter.max_frame_slice_us = 3_000;
    tighter.max_file_handles = 64;

    let mut ui_tighter = ModSandboxQuotaLimits::standard_preset();
    ui_tighter.max_asset_cache_bytes = 64 * 1024 * 1024;
    ui_tighter.max_rate_ops_per_sec = 2_500;

    ModSandboxQuotaCatalogSnapshot::new(
        3,
        "sandbox-profile-v3",
        [
            quota_entry(
                "gameplay.balance",
                ModSandboxQuotaTier::Standard,
                tighter,
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "ui.hud",
                ModSandboxQuotaTier::Strict,
                ui_tighter,
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "security.core",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Immutable,
            ),
        ],
    )
    .expect("target v3 catalog")
}

#[test]
fn e2e_atomic_save_load_apply_and_lookup_by_patch_id_and_seq() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModSandboxQuotaDeltaPatchStore::open(temp.path()).expect("open store");
    assert_eq!(store.load_active().expect("empty active"), None);

    let base = make_base_catalog();
    let v2 = make_target_v2();
    let v3 = make_target_v3();

    let p1 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        1,
        "quota-patch-001",
        BTreeSet::from([String::from("persist-293")]),
        BTreeMap::from([(String::from("author"), String::from("sandbox-pipeline"))]),
    )
    .expect("plan p1");
    assert_eq!(p1.stats.entries_added, 1);
    assert_eq!(p1.stats.entries_modified, 1);
    assert_eq!(p1.stats.entries_removed, 0);
    assert_eq!(p1.stats.privilege_escalations, 0);
    assert_eq!(
        p1.preflight_audit.status,
        ModSandboxQuotaDeltaAuditStatus::Clean
    );

    let r1 = store.save_snapshot(&p1).expect("save p1");
    assert_eq!(r1.snapshot_seq, 1);
    assert_eq!(r1.patch_id, "quota-patch-001");
    assert!(r1.bytes_written > 0);
    assert_eq!(r1.payload_blake3_hex, p1.payload_blake3_hex);
    assert_eq!(r1.content_blake3_hex, p1.content_blake3_hex);
    assert!(r1.pruned_sequences.is_empty());

    let applied_v2 = store
        .apply_active_to_catalog_snapshot(&base, 2)
        .expect("apply active p1");
    assert_eq!(applied_v2.catalog_blake3_hex, v2.catalog_blake3_hex);
    assert_eq!(applied_v2.entries, v2.entries);

    let p2 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &applied_v2,
        &v3,
        2,
        2,
        "quota-patch-002",
        BTreeSet::from([String::from("persist-293"), String::from("wave-2")]),
        BTreeMap::from([(String::from("author"), String::from("sandbox-pipeline"))]),
    )
    .expect("plan p2");
    assert_eq!(p2.stats.entries_modified, 1);
    assert_eq!(p2.stats.entries_removed, 1);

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
            .load_by_patch_id("quota-patch-001")
            .expect("load by patch_id 1"),
        p1
    );
    assert_eq!(
        store
            .load_by_patch_id("quota-patch-002")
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
fn e2e_escalation_locked_quota_and_hard_ceiling_guards_without_disk_pollution() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModSandboxQuotaDeltaPatchStore::open(temp.path()).expect("open store");
    let base = make_base_catalog();
    let v2 = make_target_v2();

    let p1 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        1,
        "quota-guard-001",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan p1");
    store.save_snapshot(&p1).expect("save p1");
    let baseline_bytes = fs::read(store.active_path()).expect("read active baseline");

    // 1. Non-monotonic sequence rejected without modifying disk.
    let non_mono = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        2,
        "quota-guard-non-mono",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan non_mono");
    assert!(matches!(
        store.save_snapshot(&non_mono),
        Err(ModSandboxQuotaDeltaPatchStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1,
        })
    ));

    // 2. Duplicate patch_id rejected without modifying disk.
    let dup_id = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        2,
        2,
        "quota-guard-001",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan dup_id");
    assert!(matches!(
        store.save_snapshot(&dup_id),
        Err(ModSandboxQuotaDeltaPatchStoreError::DuplicatePatchId {
            existing_sequence: 1,
            ..
        })
    ));

    // 3. Base digest & profile preconditions fail cleanly during apply.
    let wrong_profile =
        ModSandboxQuotaCatalogSnapshot::new(1, "other-profile", []).expect("wrong profile catalog");
    assert!(matches!(
        apply_mod_sandbox_quota_delta_patch_to_catalog(&wrong_profile, &p1, 2),
        Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
            field: "base_profile_id",
            ..
        })
    ));

    let wrong_digest = ModSandboxQuotaCatalogSnapshot::new(1, "sandbox-profile-v1", [])
        .expect("empty catalog with matching profile");
    assert!(matches!(
        apply_mod_sandbox_quota_delta_patch_to_catalog(&wrong_digest, &p1, 2),
        Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
            field: "base_catalog_blake3_hex",
            ..
        })
    ));

    // 4. Privilege escalation + locked quota mutation + hard ceiling gates.
    let mut escalated_limits = ModSandboxQuotaLimits::standard_preset();
    escalated_limits.max_memory_bytes = 512 * 1024 * 1024;
    escalated_limits.max_rate_ops_per_sec = 20_000;

    let gated_target = ModSandboxQuotaCatalogSnapshot::new(
        2,
        "sandbox-profile-gated",
        [
            quota_entry(
                "gameplay.balance",
                ModSandboxQuotaTier::Elevated,
                escalated_limits,
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "ui.hud",
                ModSandboxQuotaTier::Standard,
                ModSandboxQuotaLimits::standard_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "security.core",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::LockCeiling,
            ),
        ],
    )
    .expect("gated target");

    let gated_patch = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &gated_target,
        2,
        2,
        "quota-guard-gated",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("gated patch");
    assert_eq!(gated_patch.stats.privilege_escalations, 1);
    assert_eq!(gated_patch.stats.locked_entries_modified, 1);
    assert_eq!(
        gated_patch.preflight_audit.status,
        ModSandboxQuotaDeltaAuditStatus::Warning
    );

    // Default options reject privilege escalation on `gameplay.balance` (comes first in BTreeMap order).
    assert!(matches!(
        apply_mod_sandbox_quota_delta_patch_to_catalog(&base, &gated_patch, 2),
        Err(ModSandboxQuotaDeltaPatchStoreError::PrivilegeEscalationUnapproved { .. })
    ));

    // Approving only escalation still blocks locked `security.core`.
    let esc_only =
        ModSandboxQuotaDeltaApprovalOptions::with_approved_escalations(["gameplay.balance"]);
    assert!(matches!(
        apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(
            &base,
            &gated_patch,
            2,
            &esc_only,
        ),
        Err(ModSandboxQuotaDeltaPatchStoreError::LockedQuotaMutationUnapproved { .. })
    ));

    // Both approved, but hard ceiling blocks `max_rate_ops_per_sec`.
    let mut both = esc_only;
    both.approved_locked_mod_ids
        .insert(String::from("security.core"));
    both.hard_ceiling = ModSandboxQuotaHardCeiling {
        max_rate_ops_per_sec_ceiling: Some(10_000),
        ..ModSandboxQuotaHardCeiling::default()
    };
    assert!(matches!(
        apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(&base, &gated_patch, 2, &both),
        Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
            field: "max_rate_ops_per_sec",
            actual: 20_000,
            max_allowed: 10_000,
            ..
        })
    ));

    // Raising hard ceiling allows clean apply.
    both.hard_ceiling.max_rate_ops_per_sec_ceiling = Some(50_000);
    let applied =
        apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(&base, &gated_patch, 2, &both)
            .expect("apply with full approval");
    assert_eq!(applied.catalog_blake3_hex, gated_target.catalog_blake3_hex);

    // Active file bytes on disk remain untouched after all rejected operations.
    let after_bytes = fs::read(store.active_path()).expect("read active after rejections");
    assert_eq!(after_bytes, baseline_bytes);
}

#[test]
fn e2e_fault_injection_rollback_and_multi_tier_quarantine_recovery() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModSandboxQuotaDeltaPatchStore::open(temp.path()).expect("open store");
    let base = make_base_catalog();
    let v2 = make_target_v2();
    let v3 = make_target_v3();

    let p1 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v2,
        1,
        1,
        "quota-fault-001",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p1");
    store.save_snapshot(&p1).expect("save p1");

    let p2 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &v2,
        &v3,
        2,
        2,
        "quota-fault-002",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p2");
    store.save_snapshot(&p2).expect("save p2");

    let p3 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &v3,
        3,
        3,
        "quota-fault-003",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("p3");

    // 1. FailBeforeReplace rolls back cleanly without affecting active seq 2.
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            ModSandboxQuotaDeltaPatchFaultInjection::FailBeforeReplace,
        ),
        Err(ModSandboxQuotaDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.load_active().expect("active intact"),
        Some(p2.clone())
    );

    // 2. FailDuringReplaceRollback restores active seq 2 cleanly.
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            ModSandboxQuotaDeltaPatchFaultInjection::FailDuringReplaceRollback,
        ),
        Err(ModSandboxQuotaDeltaPatchStoreError::RolledBack { .. })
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
            ModSandboxQuotaDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        ),
        Err(ModSandboxQuotaDeltaPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    let safe = store.load_active_safe().expect("safe load self-heals");
    let rec = safe.recovery.expect("recovery report must be present");
    assert_eq!(
        rec.source,
        ModSandboxQuotaDeltaPatchRecoverySource::BackupRestored
    );
    assert_eq!(rec.quarantined_files.len(), 1);
    assert!(rec.quarantined_files[0].quarantine_path.exists());
    assert_eq!(safe.snapshot, Some(p2.clone()));
    assert_eq!(store.load_active().expect("healed active"), Some(p2));

    // 4. Corrupt BOTH primary and .bak: strict recovery returns clear RecoveryFailed error,
    //    while recover() falls back to the latest valid history snapshot.
    fs::write(store.active_path(), b"CORRUPTED_PRIMARY").expect("corrupt primary");
    fs::write(store.active_backup_path(), b"CORRUPTED_BACKUP").expect("corrupt backup");

    let strict_err = store
        .recover_from_backup_strict()
        .expect_err("strict recovery must fail when both primary and .bak are corrupted");
    assert!(matches!(
        strict_err,
        ModSandboxQuotaDeltaPatchStoreError::RecoveryFailed {
            quarantined_count: 2,
            ..
        }
    ));

    let hist_rec = store
        .recover()
        .expect("recover falls back to latest valid history snapshot");
    assert_eq!(
        hist_rec.source,
        ModSandboxQuotaDeltaPatchRecoverySource::HistoryRestored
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
        ModSandboxQuotaDeltaPatchRecoverySource::DegradedToEmpty
    );
}

#[test]
fn e2e_history_ring_pruning_rollback_by_seq_and_patch_id_and_diff() {
    let temp = TempDir::new().expect("temp dir");
    let cfg = ModSandboxQuotaDeltaPatchStoreConfig {
        max_history: 3,
        max_quarantine_files: 4,
    };
    let store = ModSandboxQuotaDeltaPatchStore::open_with_config(temp.path(), cfg)
        .expect("open with config");
    let base = make_base_catalog();

    for seq in 1..=5_u64 {
        let mut shared_limits = ModSandboxQuotaLimits::standard_preset();
        shared_limits.max_memory_bytes = (64 + seq * 16) * 1024 * 1024;

        let mut entries = vec![
            quota_entry(
                "gameplay.balance",
                ModSandboxQuotaTier::Standard,
                shared_limits,
                ModSandboxQuotaLockPolicy::Unlocked,
            ),
            quota_entry(
                "security.core",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Immutable,
            ),
        ];
        if seq == 3 {
            entries.push(quota_entry(
                "mod.only_in_seq3",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
            ));
        }
        if seq == 5 {
            entries.push(quota_entry(
                "mod.only_in_seq5",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
            ));
        }
        let target =
            ModSandboxQuotaCatalogSnapshot::new(seq + 1, format!("sandbox-rev-{seq}"), entries)
                .expect("target rev");
        let patch = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            seq,
            seq,
            format!("quota-ring-{seq:03}"),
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
        Err(ModSandboxQuotaDeltaPatchStoreError::SnapshotNotFound { sequence: 1 })
    ));

    // Structured diff between seq 3 and seq 5.
    let diff = store.diff_sequences(3, 5).expect("diff 3 -> 5");
    assert_eq!(diff.from_seq, 3);
    assert_eq!(diff.to_seq, 5);
    assert!(!diff.is_empty());
    assert_eq!(diff.diff_blake3_hex.len(), 64);
    assert!(diff.quota_delta_changes.iter().any(|e| {
        e.mod_id == "mod.only_in_seq5"
            && e.change == ModSandboxQuotaDeltaPatchDiffChangeKind::Added
            && e.to_op == Some(ModSandboxQuotaDeltaOpKind::Add)
    }));
    assert!(diff.quota_delta_changes.iter().any(|e| {
        e.mod_id == "gameplay.balance"
            && e.change == ModSandboxQuotaDeltaPatchDiffChangeKind::Modified
    }));
    assert!(diff.quota_delta_changes.iter().any(|e| {
        e.mod_id == "mod.only_in_seq3"
            && e.change == ModSandboxQuotaDeltaPatchDiffChangeKind::Removed
    }));

    let s3 = store.load_history_sequence(3).expect("load seq 3");
    let s5 = store.load_history_sequence(5).expect("load seq 5");
    let direct_diff = diff_mod_sandbox_quota_delta_patch_snapshots(&s3, &s5).expect("direct diff");
    assert_eq!(direct_diff, diff);

    // Rollback by sequence (to seq 4 as new seq 6).
    let rb_seq = store
        .rollback_to_sequence(4, 6, "quota-rollback-to-4")
        .expect("rollback to seq 4");
    assert_eq!(rb_seq.source_sequence, 4);
    assert_eq!(rb_seq.source_patch_id, "quota-ring-004");
    assert_eq!(rb_seq.new_sequence, 6);
    assert_eq!(rb_seq.new_patch_id, "quota-rollback-to-4");
    let active6 = store
        .load_active()
        .expect("load active 6")
        .expect("present");
    assert_eq!(active6.snapshot_seq, 6);
    assert_eq!(active6.target_profile_id, "sandbox-rev-4");

    // Rollback by patch_id (to quota-ring-005 as new seq 7).
    let rb_id = store
        .rollback_to_patch_id("quota-ring-005", 7, "quota-rollback-to-5")
        .expect("rollback by patch_id");
    assert_eq!(rb_id.source_sequence, 5);
    assert_eq!(rb_id.source_patch_id, "quota-ring-005");
    assert_eq!(rb_id.new_sequence, 7);
    let active7 = store
        .load_active()
        .expect("load active 7")
        .expect("present");
    assert_eq!(active7.snapshot_seq, 7);
    assert_eq!(active7.target_profile_id, "sandbox-rev-5");
}

#[test]
fn e2e_canonical_ron_json_roundtrip_into_buffers_and_dual_digest_tamper_rejection() {
    let base_a = make_base_catalog();
    let target_a = make_target_v2();

    // Reversed entry insertion order produces identical digests and canonical text.
    let mut rev_entries: Vec<ModSandboxQuotaEntry> = target_a.entries.values().cloned().collect();
    rev_entries.reverse();
    let target_b = ModSandboxQuotaCatalogSnapshot::new(2, "sandbox-profile-v2", rev_entries)
        .expect("reversed target");
    assert_eq!(target_a.catalog_blake3_hex, target_b.catalog_blake3_hex);

    let p_a = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base_a,
        &target_a,
        1,
        1,
        "quota-det-001",
        BTreeSet::from([String::from("alpha"), String::from("beta")]),
        BTreeMap::from([(String::from("env"), String::from("ci"))]),
    )
    .expect("p_a");
    let p_b = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base_a,
        &target_b,
        1,
        1,
        "quota-det-001",
        BTreeSet::from([String::from("beta"), String::from("alpha")]),
        BTreeMap::from([(String::from("env"), String::from("ci"))]),
    )
    .expect("p_b");

    assert_eq!(p_a.payload_blake3_hex, p_b.payload_blake3_hex);
    assert_eq!(p_a.content_blake3_hex, p_b.content_blake3_hex);

    let ron_a = to_canonical_mod_sandbox_quota_delta_patch_ron(&p_a).expect("ron a");
    let ron_b = to_canonical_mod_sandbox_quota_delta_patch_ron(&p_b).expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains("\r\n"));
    assert!(ron_a.ends_with('\n'));

    let json_a = to_canonical_mod_sandbox_quota_delta_patch_json(&p_a).expect("json a");
    let json_b = to_canonical_mod_sandbox_quota_delta_patch_json(&p_b).expect("json b");
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains("\r\n"));
    assert!(json_a.ends_with('\n'));

    // *_into buffer reuse overwrites dirty buffer cleanly and matches byte-for-byte.
    let mut ron_buf = String::from("DIRTY_RON_PREFIX");
    to_canonical_mod_sandbox_quota_delta_patch_ron_into(&p_a, &mut ron_buf).expect("ron into");
    assert_eq!(ron_buf, ron_a);

    let mut json_buf = String::from("DIRTY_JSON_PREFIX");
    to_canonical_mod_sandbox_quota_delta_patch_json_into(&p_a, &mut json_buf).expect("json into");
    assert_eq!(json_buf, json_a);

    // Roundtrip str & bytes + CRLF tolerance.
    assert_eq!(
        parse_mod_sandbox_quota_delta_patch_ron_str(&ron_a, "ron_str").expect("ron str"),
        p_a
    );
    assert_eq!(
        parse_mod_sandbox_quota_delta_patch_ron_bytes(ron_a.as_bytes(), "ron_bytes")
            .expect("ron bytes"),
        p_a
    );
    let crlf_ron = ron_a.replace('\n', "\r\n");
    assert_eq!(
        parse_mod_sandbox_quota_delta_patch_ron_str(&crlf_ron, "crlf_ron").expect("crlf ron"),
        p_a
    );
    assert_eq!(
        parse_mod_sandbox_quota_delta_patch_json_str(&json_a, "json_str").expect("json str"),
        p_a
    );
    assert_eq!(
        parse_mod_sandbox_quota_delta_patch_json_bytes(json_a.as_bytes(), "json_bytes")
            .expect("json bytes"),
        p_a
    );

    // Unknown-field & float rejection.
    let ron_unknown = ron_a.replacen("(\n", "(\n    mystery_field: true,\n", 1);
    assert!(parse_mod_sandbox_quota_delta_patch_ron_str(&ron_unknown, "ron_unknown").is_err());

    let json_unknown = json_a.replacen("{\n", "{\n  \"mystery_field\": true,\n", 1);
    assert!(parse_mod_sandbox_quota_delta_patch_json_str(&json_unknown, "json_unknown").is_err());

    assert!(
        parse_mod_sandbox_quota_delta_patch_json_str(r#"{"schema_version": 1.25}"#, "json_float")
            .is_err()
    );

    // Payload tamper breaks payload_blake3_hex verification.
    let tampered_payload_ron = ron_a.replace("integration test quota", "tampered quota note");
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_ron_str(&tampered_payload_ron, "tampered_payload"),
        Err(ModSandboxQuotaDeltaPatchStoreError::IntegrityMismatch { context, .. })
            if context.contains("payload_blake3_hex")
    ));

    // Envelope metadata tamper breaks content_blake3_hex verification.
    let tampered_envelope_ron = ron_a.replace("\"ci\"", "\"prod-tampered\"");
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_ron_str(&tampered_envelope_ron, "tampered_envelope"),
        Err(ModSandboxQuotaDeltaPatchStoreError::IntegrityMismatch { context, .. })
            if context.contains("content_blake3_hex")
    ));
}

#[test]
fn e2e_lock_policy_lifecycle_across_multiple_patches() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModSandboxQuotaDeltaPatchStore::open(temp.path()).expect("open store");
    let base = make_base_catalog();

    // Patch 1: add a new Unlocked sandbox mod quota.
    let mut entries_v1: Vec<ModSandboxQuotaEntry> = base.entries.values().cloned().collect();
    entries_v1.push(quota_entry(
        "world.biome_pack",
        ModSandboxQuotaTier::Standard,
        ModSandboxQuotaLimits::standard_preset(),
        ModSandboxQuotaLockPolicy::Unlocked,
    ));
    let cat1_expected =
        ModSandboxQuotaCatalogSnapshot::new(2, "sandbox-biome-v1", entries_v1).expect("cat1");
    let p1 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &base,
        &cat1_expected,
        1,
        1,
        "quota-lifecycle-001",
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
        cat1.entries["world.biome_pack"].lock_policy,
        ModSandboxQuotaLockPolicy::Unlocked
    );

    // Patch 2: tighten limits and promote lock_policy to LockCeiling (no approval required).
    let mut tightened = ModSandboxQuotaLimits::standard_preset();
    tightened.max_memory_bytes = 128 * 1024 * 1024;
    let mut entries_v2 = cat1.entries.clone();
    entries_v2.insert(
        String::from("world.biome_pack"),
        quota_entry(
            "world.biome_pack",
            ModSandboxQuotaTier::Standard,
            tightened,
            ModSandboxQuotaLockPolicy::LockCeiling,
        ),
    );
    let cat2_expected =
        ModSandboxQuotaCatalogSnapshot::new(3, "sandbox-biome-v2", entries_v2.into_values())
            .expect("cat2");
    let p2 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
        &cat1,
        &cat2_expected,
        2,
        2,
        "quota-lifecycle-002",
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
        cat2.entries["world.biome_pack"].lock_policy,
        ModSandboxQuotaLockPolicy::LockCeiling
    );
}
