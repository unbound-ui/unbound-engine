use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{
    QuarantineVaultConfig, SaveSlotCorruptionQuarantineVault, VaultCommitOutcome,
    VaultCorruptionKind, VaultSlotHealth, compute_vault_payload_digest,
};

#[test]
fn multi_slot_commit_corruption_quarantine_and_fallback_flow() {
    let Ok(cfg) = QuarantineVaultConfig::new(3, 3, 256) else {
        panic!("valid config expected");
    };
    let Ok(mut vault) = SaveSlotCorruptionQuarantineVault::with_config(cfg) else {
        panic!("vault creation failed");
    };

    let p1 = b"campaign-chapter-1".to_vec();
    let d1 = compute_vault_payload_digest(&p1);
    assert!(matches!(
        vault.commit_verified_payload("campaign", 1, 100, p1, d1),
        Ok(VaultCommitOutcome::Committed { generation: 1, .. })
    ));

    let p2 = b"campaign-chapter-2".to_vec();
    let d2 = compute_vault_payload_digest(&p2);
    assert!(matches!(
        vault.commit_verified_payload("campaign", 2, 200, p2, d2),
        Ok(VaultCommitOutcome::Committed { generation: 2, .. })
    ));

    let bad_payload = b"corrupted-chapter-3".to_vec();
    let actual_digest = compute_vault_payload_digest(&bad_payload);
    let expected_digest = [0x11_u8; 32];
    let Ok(outcome) =
        vault.commit_verified_payload("campaign", 3, 300, bad_payload, expected_digest)
    else {
        panic!("corrupted commit should quarantine");
    };
    assert_eq!(
        outcome,
        VaultCommitOutcome::QuarantinedAndRolledBack {
            quarantine_seq: 1,
            reason: VaultCorruptionKind::DigestMismatch {
                expected: expected_digest,
                actual: actual_digest,
            },
            rolled_back_generation: 2,
            rolled_back_digest: d2,
            evicted_quarantine_seq: None,
        }
    );

    let Ok(struct_outcome) = vault.quarantine_structural_corruption(
        "ironman",
        1,
        310,
        b"truncated-header".to_vec(),
        None,
        0xDEAD,
    ) else {
        panic!("structural corruption should quarantine");
    };
    assert_eq!(
        struct_outcome,
        VaultCommitOutcome::QuarantinedWithoutFallback {
            quarantine_seq: 2,
            reason: VaultCorruptionKind::StructuralMalformed { code: 0xDEAD },
            evicted_quarantine_seq: None,
        }
    );

    let summary = vault.summary_diagnostics();
    assert_eq!(summary.slot_count, 2);
    assert_eq!(summary.healthy_slot_count, 0);
    assert_eq!(summary.degraded_slot_count, 1);
    assert_eq!(summary.critical_slot_count, 1);
    assert_eq!(summary.total_healthy_copies, 2);
    assert_eq!(summary.total_quarantined_entries, 2);
    assert_eq!(summary.total_rollbacks, 1);

    let all_diags = vault.all_slot_diagnostics();
    let slot_names: Vec<&str> = all_diags.iter().map(|d| d.slot_id.as_str()).collect();
    assert_eq!(slot_names, vec!["campaign", "ironman"]);
}

#[test]
fn active_bitflip_verification_cascades_back_to_earlier_healthy_generation() {
    let Ok(cfg) = QuarantineVaultConfig::new(3, 4, 256) else {
        panic!("valid config expected");
    };
    let Ok(mut vault_a) = SaveSlotCorruptionQuarantineVault::with_config(cfg) else {
        panic!("vault_a creation failed");
    };
    let Ok(mut vault_b) = SaveSlotCorruptionQuarantineVault::with_config(cfg) else {
        panic!("vault_b creation failed");
    };

    for vault in [&mut vault_a, &mut vault_b] {
        for gen_id in 1_u64..=3 {
            let payload = format!("world-snapshot-gen-{gen_id}").into_bytes();
            let digest = compute_vault_payload_digest(&payload);
            assert!(
                vault
                    .commit_verified_payload("autosave", gen_id, gen_id * 50, payload, digest)
                    .is_ok()
            );
        }

        assert_eq!(
            vault.tamper_latest_healthy_byte_for_test("autosave", 0, 0xFF),
            Ok(true)
        );

        let Ok(Some(recovered)) = vault.verify_active_or_rollback("autosave", 999) else {
            panic!("expected fallback to generation 2");
        };
        assert_eq!(recovered.generation, 2);
    }

    assert_eq!(vault_a.state_hash(), vault_b.state_hash());
    let Some(diag) = vault_a.slot_diagnostics("autosave") else {
        panic!("diagnostics expected");
    };
    assert_eq!(diag.health, VaultSlotHealth::Degraded);
    assert_eq!(diag.active_healthy_generation, Some(2));
    assert_eq!(diag.healthy_copy_count, 2);
    assert_eq!(diag.quarantine_count, 1);
    assert_eq!(diag.rollback_count, 1);
}

#[test]
fn fifo_eviction_config_resize_and_global_purge_consistency() {
    let Ok(cfg) = QuarantineVaultConfig::new(4, 3, 64) else {
        panic!("valid config expected");
    };
    let Ok(mut vault) = SaveSlotCorruptionQuarantineVault::with_config(cfg) else {
        panic!("vault creation failed");
    };

    for gen_id in 1_u64..=4 {
        let payload = format!("g{gen_id}").into_bytes();
        let digest = compute_vault_payload_digest(&payload);
        assert!(
            vault
                .commit_verified_payload("slot_1", gen_id, gen_id * 10, payload, digest)
                .is_ok()
        );
    }

    for seq in 1_u64..=4 {
        assert!(
            vault
                .quarantine_structural_corruption(
                    "slot_1",
                    10 + seq,
                    100 + seq,
                    b"bad".to_vec(),
                    None,
                    7
                )
                .is_ok()
        );
    }

    let Ok(tighter) = QuarantineVaultConfig::new(2, 1, 64) else {
        panic!("tighter config expected");
    };
    assert!(vault.update_config(tighter).is_ok());

    let Some(diag) = vault.slot_diagnostics("slot_1") else {
        panic!("diagnostics expected");
    };
    assert_eq!(diag.healthy_copy_count, 2);
    assert_eq!(diag.active_healthy_generation, Some(4));
    assert_eq!(diag.quarantine_count, 1);
    assert_eq!(diag.fifo_eviction_count, 3);

    assert_eq!(vault.purge_all_quarantine(), 1);
    assert_eq!(
        vault.slot_diagnostics("slot_1").map(|d| d.health),
        Some(VaultSlotHealth::Healthy)
    );
}

#[test]
fn pie_snapshot_restore_and_reset_preserve_exact_state_hash() {
    let mut vault = SaveSlotCorruptionQuarantineVault::new();
    let baseline = b"editor-baseline-save".to_vec();
    let baseline_digest = compute_vault_payload_digest(&baseline);
    assert!(
        vault
            .commit_verified_payload("slot_editor", 1, 10, baseline, baseline_digest)
            .is_ok()
    );

    let baseline_hash = vault.state_hash();
    vault.capture_pie_snapshot();

    let pie_gen2 = b"pie-session-progress".to_vec();
    let pie_digest2 = compute_vault_payload_digest(&pie_gen2);
    assert!(
        vault
            .commit_verified_payload("slot_editor", 2, 20, pie_gen2, pie_digest2)
            .is_ok()
    );
    assert!(
        vault
            .commit_verified_payload(
                "slot_editor",
                3,
                30,
                b"bad-pie-write".to_vec(),
                [0xEE_u8; 32]
            )
            .is_ok()
    );
    assert!(
        vault
            .quarantine_structural_corruption("pie_temp_slot", 1, 40, b"tmp".to_vec(), None, 99)
            .is_ok()
    );
    assert_ne!(vault.state_hash(), baseline_hash);

    vault.restore_pie_snapshot();
    assert_eq!(vault.state_hash(), baseline_hash);
    assert_eq!(vault.summary_diagnostics().slot_count, 1);
    assert_eq!(
        vault.latest_healthy("slot_editor").map(|c| c.generation),
        Some(1)
    );
    assert!(vault.quarantine_records("pie_temp_slot").is_none());

    vault.reset_pie_state();
    assert_eq!(vault.summary_diagnostics().slot_count, 0);
    assert_eq!(
        vault.state_hash(),
        SaveSlotCorruptionQuarantineVault::new().state_hash()
    );
}
