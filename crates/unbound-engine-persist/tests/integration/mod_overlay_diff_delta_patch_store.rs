use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_OVERLAY_DIFF_DELTA_PATCH_SCHEMA_VERSION, ModOverlayDiffAssetOwnershipSpec,
    ModOverlayDiffBaselineSnapshot, ModOverlayDiffConflictPolicy,
    ModOverlayDiffDeltaApprovalOptions, ModOverlayDiffDeltaPatchFaultInjection,
    ModOverlayDiffDeltaPatchRecoverySource, ModOverlayDiffDeltaPatchSnapshot,
    ModOverlayDiffDeltaPatchStore, ModOverlayDiffDeltaPatchStoreConfig,
    ModOverlayDiffDeltaPatchStoreError, ModOverlayDiffDeltaPreflightVerdict,
    ModOverlayDiffLayerKind, ModOverlayDiffLayerSpec, ModOverlayDiffShadowConflictSpec,
    ModOverlayDiffShadowKind, apply_mod_overlay_diff_delta_patch_to_baseline,
    apply_mod_overlay_diff_delta_patch_to_baseline_with_options,
    diff_mod_overlay_diff_delta_patch_snapshots, parse_mod_overlay_diff_delta_patch_json_bytes,
    parse_mod_overlay_diff_delta_patch_json_str, parse_mod_overlay_diff_delta_patch_ron_bytes,
    parse_mod_overlay_diff_delta_patch_ron_str, to_canonical_mod_overlay_diff_delta_patch_json,
    to_canonical_mod_overlay_diff_delta_patch_json_into,
    to_canonical_mod_overlay_diff_delta_patch_ron,
    to_canonical_mod_overlay_diff_delta_patch_ron_into,
};

fn hex32(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn base_layer() -> ModOverlayDiffLayerSpec {
    ModOverlayDiffLayerSpec {
        mount_id: String::from("base"),
        kind: ModOverlayDiffLayerKind::Base,
        priority: 0,
        mod_id: None,
        version: None,
    }
}

fn mod_layer(mount_id: &str, mod_id: &str, priority: i32) -> ModOverlayDiffLayerSpec {
    ModOverlayDiffLayerSpec {
        mount_id: String::from(mount_id),
        kind: ModOverlayDiffLayerKind::Mod,
        priority,
        mod_id: Some(String::from(mod_id)),
        version: Some(String::from("1.0.0")),
    }
}

fn sample_baseline() -> ModOverlayDiffBaselineSnapshot {
    let base = base_layer();
    let mod_alpha = mod_layer("mod_alpha", "studio.alpha", 10);

    let mut layers = BTreeMap::new();
    layers.insert(base.mount_id.clone(), base.clone());
    layers.insert(mod_alpha.mount_id.clone(), mod_alpha.clone());

    let mut assets = BTreeMap::new();
    assets.insert(
        String::from("core/engine.ron"),
        ModOverlayDiffAssetOwnershipSpec {
            path: String::from("core/engine.ron"),
            winner: base.clone(),
            shadowed: Vec::new(),
            kind: ModOverlayDiffShadowKind::Uncontested,
            winning_content_blake3_hex: hex32(0x11),
            winning_byte_len: 512,
        },
    );
    assets.insert(
        String::from("gameplay/items.ron"),
        ModOverlayDiffAssetOwnershipSpec {
            path: String::from("gameplay/items.ron"),
            winner: mod_alpha,
            shadowed: vec![base],
            kind: ModOverlayDiffShadowKind::ModOverridesBase,
            winning_content_blake3_hex: hex32(0x22),
            winning_byte_len: 1024,
        },
    );

    let mut protected_path_prefixes = BTreeSet::new();
    protected_path_prefixes.insert(String::from("core/"));

    let mut locked_mount_ids = BTreeSet::new();
    locked_mount_ids.insert(String::from("base"));

    ModOverlayDiffBaselineSnapshot {
        workspace_id: String::from("ws-overlay-int"),
        revision: 1,
        source_audit_digest_blake3_hex: Some(hex32(0xa0)),
        conflict_policy: ModOverlayDiffConflictPolicy::default(),
        protected_path_prefixes,
        locked_mount_ids,
        layers,
        assets,
        conflicts: BTreeMap::new(),
    }
}

fn build_from_pair(
    patch_id: &str,
    sequence: u64,
    prev_audit_hash: Option<String>,
    base: &ModOverlayDiffBaselineSnapshot,
    target: &ModOverlayDiffBaselineSnapshot,
) -> ModOverlayDiffDeltaPatchSnapshot {
    let mut notes = BTreeMap::new();
    notes.insert(String::from("ticket"), String::from("SPEC-293"));
    let Ok(snap) = ModOverlayDiffDeltaPatchSnapshot::from_baselines(
        patch_id,
        sequence,
        "ci_engineer",
        format!("apply {patch_id}"),
        prev_audit_hash,
        base,
        target,
        notes,
    ) else {
        panic!("from_baselines failed for {patch_id}");
    };
    snap
}

#[test]
fn end_to_end_lifecycle_diff_rollback_replay_and_audit_chain() {
    let Ok(temp) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let Ok(store) = ModOverlayDiffDeltaPatchStore::open(temp.path()) else {
        panic!("open store failed");
    };

    let base_r1 = sample_baseline();

    // Revision 1 -> 2: add mod_beta layer and gameplay/enemies.ron asset
    let mut r2 = base_r1.clone();
    r2.revision = 2;
    let mod_beta = mod_layer("mod_beta", "studio.beta", 20);
    r2.layers
        .insert(mod_beta.mount_id.clone(), mod_beta.clone());
    r2.assets.insert(
        String::from("gameplay/enemies.ron"),
        ModOverlayDiffAssetOwnershipSpec {
            path: String::from("gameplay/enemies.ron"),
            winner: mod_beta.clone(),
            shadowed: Vec::new(),
            kind: ModOverlayDiffShadowKind::Uncontested,
            winning_content_blake3_hex: hex32(0x33),
            winning_byte_len: 2048,
        },
    );
    let p1 = build_from_pair("overlay-p1", 1, None, &base_r1, &r2);
    assert_eq!(
        p1.schema_version,
        MOD_OVERLAY_DIFF_DELTA_PATCH_SCHEMA_VERSION
    );
    assert_eq!(
        p1.preflight_audit.verdict,
        ModOverlayDiffDeltaPreflightVerdict::Approved
    );
    let Ok(save1) = store.save_snapshot(&p1) else {
        panic!("save p1 failed");
    };
    assert_eq!(save1.saved_sequence, 1);
    assert!(!save1.archived_previous);

    // Revision 2 -> 3: update gameplay/items.ron and add benign ModVsModConflict
    let mut r3 = r2.clone();
    r3.revision = 3;
    r3.source_audit_digest_blake3_hex = Some(hex32(0xb0));
    if let Some(items) = r3.assets.get_mut("gameplay/items.ron") {
        items.winner = mod_beta.clone();
        items.winning_content_blake3_hex = hex32(0x44);
        items.winning_byte_len = 1536;
        items.kind = ModOverlayDiffShadowKind::ModVsModConflict;
    }
    r3.conflicts.insert(
        String::from("gameplay/items.ron"),
        ModOverlayDiffShadowConflictSpec {
            path: String::from("gameplay/items.ron"),
            kind: ModOverlayDiffShadowKind::ModVsModConflict,
            winner: mod_beta,
            contending_mods: vec![mod_layer("mod_alpha", "studio.alpha", 10)],
            same_priority_contenders: Vec::new(),
            shadowed_by_patch: false,
        },
    );
    let p2 = build_from_pair("overlay-p2", 2, Some(p1.audit_hash.clone()), &r2, &r3);
    assert_eq!(
        p2.preflight_audit.verdict,
        ModOverlayDiffDeltaPreflightVerdict::Warning
    );
    let Ok(save2) = store.save_snapshot(&p2) else {
        panic!("save p2 failed");
    };
    assert_eq!(save2.saved_sequence, 2);
    assert!(save2.archived_previous);

    // Lookup by patch_id and list history
    let Ok(found_p1) = store.load_by_patch_id("overlay-p1") else {
        panic!("load_by_patch_id p1 failed");
    };
    assert_eq!(found_p1, Some(p1.clone()));
    let Ok(found_p2) = store.load_by_patch_id("overlay-p2") else {
        panic!("load_by_patch_id p2 failed");
    };
    assert_eq!(found_p2, Some(p2.clone()));

    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].sequence, 1);
    assert_eq!(history[0].patch_id, "overlay-p1");

    // Structured diff between seq 1 and seq 2
    let Ok(diff_1_2) = store.diff_sequences(1, 2) else {
        panic!("diff_sequences failed");
    };
    let Ok(diff_direct) = diff_mod_overlay_diff_delta_patch_snapshots(&p1, &p2) else {
        panic!("diff direct failed");
    };
    assert_eq!(diff_1_2, diff_direct);
    assert!(!diff_1_2.entries.is_empty());

    // Audit chain verification
    let Ok(chain) = store.verify_audit_chain() else {
        panic!("verify_audit_chain failed");
    };
    assert_eq!(chain.verified_sequences, vec![1, 2]);
    assert_eq!(chain.head_audit_hash, Some(p2.audit_hash.clone()));

    // Replay full history onto initial baseline
    let Ok(replayed) = store.replay_history_onto_baseline(
        &base_r1,
        None,
        &ModOverlayDiffDeltaApprovalOptions::default(),
    ) else {
        panic!("replay_history_onto_baseline failed");
    };
    assert_eq!(replayed.initial_revision, 1);
    assert_eq!(replayed.final_revision, 3);
    assert_eq!(replayed.applied_sequences, vec![1, 2]);
    assert_eq!(replayed.resulting_snapshot, r3);

    // Apply active directly to r2
    let Ok(applied_r3) = store.apply_active_to_baseline(&r2) else {
        panic!("apply_active_to_baseline failed");
    };
    assert_eq!(applied_r3, r3);
    let Ok(applied_fn) = apply_mod_overlay_diff_delta_patch_to_baseline(&r2, &p2) else {
        panic!("free function apply failed");
    };
    assert_eq!(applied_fn, r3);

    // Rollback to patch_id "overlay-p1" creates sequence 3
    let Ok(rb) = store.rollback_to_patch_id(
        "overlay-p1",
        "overlay-rb-1",
        "ci_operator",
        "rollback to p1",
    ) else {
        panic!("rollback_to_patch_id failed");
    };
    assert_eq!(rb.previous_sequence, 2);
    assert_eq!(rb.restored_from_sequence, 1);
    assert_eq!(rb.new_sequence, 3);
    assert_eq!(rb.snapshot.content_blake3_hex, p1.content_blake3_hex);

    let Ok(chain_after_rb) = store.verify_audit_chain() else {
        panic!("verify_audit_chain after rollback failed");
    };
    assert_eq!(chain_after_rb.verified_sequences, vec![1, 2, 3]);
}

#[test]
fn protected_path_locked_mount_and_conflict_policy_gate_zero_side_effects_and_approved_path() {
    let Ok(temp) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let Ok(store) = ModOverlayDiffDeltaPatchStore::open(temp.path()) else {
        panic!("open store failed");
    };

    let base = sample_baseline();

    // 1) Mutating protected path core/engine.ron must be blocked with zero side effects
    let mut target_protected = base.clone();
    target_protected.revision = 2;
    if let Some(core_asset) = target_protected.assets.get_mut("core/engine.ron") {
        core_asset.winning_content_blake3_hex = hex32(0x99);
    }
    let p_protected = build_from_pair("patch-prot-1", 1, None, &base, &target_protected);
    assert_eq!(
        p_protected.preflight_audit.verdict,
        ModOverlayDiffDeltaPreflightVerdict::Blocked
    );

    assert!(matches!(
        store.save_snapshot(&p_protected),
        Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
            code: "PROTECTED_PATH_MUTATION_BLOCKED",
            ..
        })
    ));
    assert_eq!(store.load_active(), Ok(None));

    // With protected path + locked mount approval token (since base mount is locked too)
    let approved_opts = ModOverlayDiffDeltaApprovalOptions::default()
        .with_approval_token("tok-overlay-approved-001");
    assert!(
        store
            .save_snapshot_with_options(&p_protected, &approved_opts)
            .is_ok()
    );
    let Ok(applied) = apply_mod_overlay_diff_delta_patch_to_baseline_with_options(
        &base,
        &p_protected,
        &approved_opts,
    ) else {
        panic!("approved apply failed");
    };
    assert_eq!(applied, target_protected);

    // 2) Weakening conflict_policy without approval is blocked with zero side effects
    let mut target_weak = target_protected.clone();
    target_weak.revision = 3;
    target_weak
        .conflict_policy
        .forbid_same_priority_mod_conflict = false;
    let p_weak = build_from_pair(
        "patch-weak-policy",
        2,
        Some(p_protected.audit_hash.clone()),
        &target_protected,
        &target_weak,
    );
    assert!(matches!(
        store.save_snapshot(&p_weak),
        Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
            code: "CONFLICT_POLICY_WEAKENED_BLOCKED",
            ..
        })
    ));
    // Active snapshot remains unchanged at sequence 1
    let Ok(Some(still_active)) = store.load_active() else {
        panic!("expected sequence 1 active");
    };
    assert_eq!(still_active.sequence, 1);

    // 3) Introducing SamePriorityModConflict under default policy is blocked without override
    let mut target_high_risk = target_protected.clone();
    target_high_risk.revision = 3;
    target_high_risk.conflicts.insert(
        String::from("gameplay/items.ron"),
        ModOverlayDiffShadowConflictSpec {
            path: String::from("gameplay/items.ron"),
            kind: ModOverlayDiffShadowKind::SamePriorityModConflict,
            winner: mod_layer("mod_alpha", "studio.alpha", 10),
            contending_mods: vec![mod_layer("mod_beta", "studio.beta", 10)],
            same_priority_contenders: vec![String::from("mod_alpha"), String::from("mod_beta")],
            shadowed_by_patch: false,
        },
    );
    let p_high_risk = build_from_pair(
        "patch-high-risk",
        2,
        Some(p_protected.audit_hash.clone()),
        &target_protected,
        &target_high_risk,
    );
    assert!(matches!(
        store.save_snapshot(&p_high_risk),
        Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
            code: "HIGH_RISK_CONFLICT_VIOLATION_BLOCKED",
            ..
        })
    ));
    let conflict_opts = ModOverlayDiffDeltaApprovalOptions::default()
        .with_high_risk_conflict_approval("tok-conflict-override-99");
    assert!(
        store
            .save_snapshot_with_options(&p_high_risk, &conflict_opts)
            .is_ok()
    );
}

#[test]
fn monotonic_sequence_duplicate_patch_id_delete_and_bounded_history_pruning() {
    let Ok(temp) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let cfg = ModOverlayDiffDeltaPatchStoreConfig {
        max_history: 2,
        max_quarantine: 2,
        max_payload_bytes: 1024 * 1024,
    };
    let Ok(store) = ModOverlayDiffDeltaPatchStore::open_with_config(temp.path(), cfg) else {
        panic!("open_with_config failed");
    };

    let mut cur = sample_baseline();
    let mut prev_hash = None;
    let mut last_patch = None;
    for seq in 1..=4_u64 {
        let mut next = cur.clone();
        next.revision = seq + 1;
        let layer = mod_layer(
            &format!("mod_layer_{seq}"),
            &format!("studio.mod{seq}"),
            10 + (seq as i32),
        );
        next.layers.insert(layer.mount_id.clone(), layer);
        let patch = build_from_pair(
            &format!("patch-seq-{seq}"),
            seq,
            prev_hash.clone(),
            &cur,
            &next,
        );
        let Ok(rep) = store.save_snapshot(&patch) else {
            panic!("save seq {seq} failed");
        };
        if seq == 4 {
            assert_eq!(rep.pruned_sequences, vec![1]);
        }
        prev_hash = Some(patch.audit_hash.clone());
        last_patch = Some((cur, next.clone(), patch));
        cur = next;
    }

    let Ok(hist) = store.list_history() else {
        panic!("list_history failed");
    };
    let seqs: Vec<u64> = hist.iter().map(|h| h.sequence).collect();
    assert_eq!(seqs, vec![2, 3]);

    // Non-monotonic sequence rejected
    let Some((prev_base, prev_target, active_p4)) = last_patch else {
        panic!("missing last patch");
    };
    let non_mono = build_from_pair(
        "patch-non-mono",
        4,
        Some(active_p4.audit_hash.clone()),
        &prev_base,
        &prev_target,
    );
    assert!(matches!(
        store.save_snapshot(&non_mono),
        Err(ModOverlayDiffDeltaPatchStoreError::NonMonotonicSequence {
            current: 4,
            proposed: 4
        })
    ));

    // Duplicate patch_id from history rejected
    let dup = build_from_pair(
        "patch-seq-2",
        5,
        Some(active_p4.audit_hash),
        &prev_base,
        &prev_target,
    );
    assert!(matches!(
        store.save_snapshot(&dup),
        Err(ModOverlayDiffDeltaPatchStoreError::DuplicatePatchId { .. })
    ));

    // Delete history sequence 2 and verify
    assert_eq!(store.delete_history_sequence(2), Ok(true));
    assert_eq!(store.delete_history_sequence(2), Ok(false));
    let Ok(hist_after_del) = store.list_history() else {
        panic!("list_history after delete failed");
    };
    assert_eq!(hist_after_del.len(), 1);
    assert_eq!(hist_after_del[0].sequence, 3);

    // Delete active
    assert_eq!(store.delete_active(), Ok(true));
    assert_eq!(store.load_active(), Ok(None));
}

#[test]
fn fault_injection_multi_level_recovery_and_bounded_quarantine() {
    let Ok(temp) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let cfg = ModOverlayDiffDeltaPatchStoreConfig {
        max_history: 4,
        max_quarantine: 2,
        max_payload_bytes: 1024 * 1024,
    };
    let Ok(store) = ModOverlayDiffDeltaPatchStore::open_with_config(temp.path(), cfg) else {
        panic!("open_with_config failed");
    };

    let r1 = sample_baseline();
    let mut r2 = r1.clone();
    r2.revision = 2;
    let mod_b = mod_layer("mod_beta", "studio.beta", 20);
    r2.layers.insert(mod_b.mount_id.clone(), mod_b);
    let p1 = build_from_pair("fault-p1", 1, None, &r1, &r2);
    assert!(store.save_snapshot(&p1).is_ok());

    let mut r3 = r2.clone();
    r3.revision = 3;
    let mod_c = mod_layer("mod_gamma", "studio.gamma", 30);
    r3.layers.insert(mod_c.mount_id.clone(), mod_c);
    let p2 = build_from_pair("fault-p2", 2, Some(p1.audit_hash.clone()), &r2, &r3);

    // Pre-commit fault injections roll back cleanly leaving p1 intact
    for fault in [
        ModOverlayDiffDeltaPatchFaultInjection::FailBeforeWrite,
        ModOverlayDiffDeltaPatchFaultInjection::FailAfterTempSync,
        ModOverlayDiffDeltaPatchFaultInjection::FailDuringBackupSwap,
        ModOverlayDiffDeltaPatchFaultInjection::FailReadbackVerify,
    ] {
        assert!(matches!(
            store.save_snapshot_with_fault(&p2, fault),
            Err(ModOverlayDiffDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active(), Ok(Some(p1.clone())));
    }

    // Half-write crash leaves corrupted active + valid .bak + .tmp -> recover restores from Backup
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            ModOverlayDiffDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModOverlayDiffDeltaPatchStoreError::CrashSimulated { .. })
    ));
    let Ok(outcome) = store.load_active_safe() else {
        panic!("load_active_safe failed");
    };
    assert_eq!(
        outcome.source,
        Some(ModOverlayDiffDeltaPatchRecoverySource::Backup)
    );
    assert_eq!(outcome.snapshot, Some(p1.clone()));
    assert!(outcome.recovery.had_recovery_actions());
    assert!(!outcome.recovery.removed_temp_files.is_empty());
    assert_eq!(outcome.recovery.quarantined_files.len(), 1);

    // Save p2 cleanly (p1 archived into history), then corrupt active and backup -> recovers from History
    assert!(store.save_snapshot(&p2).is_ok());
    assert!(fs::write(store.active_path(), b"corrupt-active-bytes").is_ok());
    assert!(fs::write(store.active_backup_path(), b"corrupt-backup-bytes").is_ok());
    let Ok(hist_outcome) = store.load_active_safe() else {
        panic!("load_active_safe from history failed");
    };
    assert_eq!(
        hist_outcome.source,
        Some(ModOverlayDiffDeltaPatchRecoverySource::History)
    );
    assert_eq!(hist_outcome.snapshot, Some(p1));

    // Bounded quarantine pruning enforced (max_quarantine = 2, 3 corrupt files quarantined -> 1 pruned)
    let Ok(quarantine_list) = store.list_quarantine() else {
        panic!("list_quarantine failed");
    };
    assert_eq!(quarantine_list.len(), 2);
    assert_eq!(hist_outcome.recovery.pruned_quarantine_files.len(), 1);

    // Clear quarantine removes all remaining entries
    let Ok(cleared) = store.clear_quarantine() else {
        panic!("clear_quarantine failed");
    };
    assert_eq!(cleared.len(), 2);
    assert_eq!(store.list_quarantine(), Ok(Vec::new()));
}

#[test]
fn canonical_ron_json_roundtrip_and_audit_chain_tamper_detection() {
    let Ok(temp) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let Ok(store) = ModOverlayDiffDeltaPatchStore::open(temp.path()) else {
        panic!("open store failed");
    };

    let r1 = sample_baseline();
    let mut r2 = r1.clone();
    r2.revision = 2;
    let mod_b = mod_layer("mod_beta", "studio.beta", 20);
    r2.layers.insert(mod_b.mount_id.clone(), mod_b);
    let p1 = build_from_pair("codec-p1", 1, None, &r1, &r2);

    let Ok(ron_text) = to_canonical_mod_overlay_diff_delta_patch_ron(&p1) else {
        panic!("to_canonical_ron failed");
    };
    let mut ron_buf = String::new();
    assert!(to_canonical_mod_overlay_diff_delta_patch_ron_into(&p1, &mut ron_buf).is_ok());
    assert_eq!(ron_text, ron_buf);
    assert_eq!(
        parse_mod_overlay_diff_delta_patch_ron_str(&ron_text, "test.ron"),
        Ok(p1.clone())
    );
    assert_eq!(
        parse_mod_overlay_diff_delta_patch_ron_bytes(ron_text.as_bytes(), "test.ron"),
        Ok(p1.clone())
    );

    let Ok(json_text) = to_canonical_mod_overlay_diff_delta_patch_json(&p1) else {
        panic!("to_canonical_json failed");
    };
    let mut json_buf = String::new();
    assert!(to_canonical_mod_overlay_diff_delta_patch_json_into(&p1, &mut json_buf).is_ok());
    assert_eq!(json_text, json_buf);
    assert_eq!(
        parse_mod_overlay_diff_delta_patch_json_str(&json_text, "test.json"),
        Ok(p1.clone())
    );
    assert_eq!(
        parse_mod_overlay_diff_delta_patch_json_bytes(json_text.as_bytes(), "test.json"),
        Ok(p1.clone())
    );

    // Tampered audit_hash rejected on parse and verify_audit_chain
    let tampered_ron = ron_text.replace(&p1.audit_hash, &hex32(0xff));
    assert!(matches!(
        parse_mod_overlay_diff_delta_patch_ron_str(&tampered_ron, "tampered.ron"),
        Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    assert!(store.save_snapshot(&p1).is_ok());
    assert!(fs::write(store.active_path(), tampered_ron.as_bytes()).is_ok());
    assert!(matches!(
        store.verify_audit_chain(),
        Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}
