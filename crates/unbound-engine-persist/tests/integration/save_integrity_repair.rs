use unbound_engine_core::PieParticipant;
use unbound_engine_persist::{
    DEFAULT_MAX_GENERATIONS, MAX_ALLOWED_GENERATIONS, SAVE_GENERATION_ENVELOPE_VERSION,
    SAVE_GENERATION_FIXED_HEADER_LEN, SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES,
    SaveGenerationEnvelope, SaveGenerationRing, SaveIntegrityRepairError, SaveRecoveryStatus,
    SaveRepairCode, SaveRepairPolicy,
};

#[test]
fn multi_generation_rotation_prunes_oldest_deterministically() {
    let policy = SaveRepairPolicy::new(3, SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES);
    let Ok(mut ring) = SaveGenerationRing::new(policy) else {
        panic!("ring creation must succeed");
    };

    for i in 1..=6_u64 {
        let payload = format!("state_tick_{i}").into_bytes();
        let Ok(env) = ring.write_generation("autosave_0", 1, i * 100, payload) else {
            panic!("write_generation must succeed");
        };
        assert_eq!(env.generation_seq, i);
    }

    assert_eq!(ring.generation_seqs("autosave_0"), vec![4, 5, 6]);

    let Ok(outcome) = ring.recover_slot("autosave_0", 700) else {
        panic!("healthy primary recovery must succeed");
    };
    assert_eq!(outcome.envelope.generation_seq, 6);
    assert_eq!(outcome.envelope.tick, 600);
    assert_eq!(outcome.envelope.payload, b"state_tick_6");
    assert_eq!(outcome.report.status, SaveRecoveryStatus::HealthyPrimary);
    assert_eq!(outcome.report.primary_code, SaveRepairCode::HealthyPrimary);
    assert!(outcome.report.corrupted_generations.is_empty());
    assert!(outcome.report.quarantined_generations.is_empty());
}

#[test]
fn silent_bit_flip_and_truncation_trigger_safe_degradation_and_quarantine() {
    let policy = SaveRepairPolicy::new(DEFAULT_MAX_GENERATIONS, 64 * 1024);
    let Ok(mut ring) = SaveGenerationRing::new(policy) else {
        panic!("ring creation must succeed");
    };

    assert!(
        ring.write_generation("slot_main", 2, 100, b"checkpoint_v1".to_vec())
            .is_ok()
    );
    assert!(
        ring.write_generation("slot_main", 2, 200, b"checkpoint_v2".to_vec())
            .is_ok()
    );
    assert!(
        ring.write_generation("slot_main", 2, 300, b"checkpoint_v3".to_vec())
            .is_ok()
    );
    assert!(
        ring.write_generation("slot_main", 2, 400, b"checkpoint_v4".to_vec())
            .is_ok()
    );

    let Some(gen4_len) = ring.raw_generation_bytes("slot_main", 4).map(<[u8]>::len) else {
        panic!("gen4 must exist");
    };
    assert!(
        ring.flip_generation_bit("slot_main", 4, gen4_len - 2, 5)
            .is_ok()
    );
    assert!(ring.flip_generation_bit("slot_main", 3, 25, 2).is_ok());
    assert!(
        ring.truncate_generation("slot_main", 2, SAVE_GENERATION_FIXED_HEADER_LEN + 2)
            .is_ok()
    );

    let Ok(readonly_report) = ring.inspect_slot_readonly("slot_main") else {
        panic!("readonly inspection must succeed");
    };
    assert_eq!(readonly_report.status, SaveRecoveryStatus::DegradedToBackup);
    assert_eq!(readonly_report.selected_generation_seq, Some(1));
    assert_eq!(ring.total_quarantined_count(), 0);
    assert!(ring.audit_history().is_empty());

    let Ok(outcome) = ring.recover_slot("slot_main", 450) else {
        panic!("recovery must degrade to gen1");
    };
    assert_eq!(outcome.envelope.generation_seq, 1);
    assert_eq!(outcome.envelope.tick, 100);
    assert_eq!(outcome.envelope.payload, b"checkpoint_v1");
    assert_eq!(outcome.report.status, SaveRecoveryStatus::DegradedToBackup);
    assert_eq!(
        outcome.report.primary_code,
        SaveRepairCode::RecoveredFromFallbackGeneration
    );
    assert_eq!(outcome.report.inspected_generations, vec![4, 3, 2, 1]);
    assert_eq!(outcome.report.diagnostics.len(), 3);
    assert_eq!(
        outcome.report.diagnostics[0].code,
        SaveRepairCode::PayloadDigestMismatch
    );
    assert_eq!(
        outcome.report.diagnostics[1].code,
        SaveRepairCode::HeaderDigestMismatch
    );
    assert_eq!(
        outcome.report.diagnostics[2].code,
        SaveRepairCode::TruncatedSlotName
    );
    assert_eq!(ring.quarantined_records("slot_main").len(), 3);
    assert_eq!(ring.audit_history().len(), 1);
}

#[test]
fn all_generations_corrupted_and_adversarial_inputs_never_panic() {
    let policy = SaveRepairPolicy::new(2, 128);
    let Ok(mut ring) = SaveGenerationRing::new(policy) else {
        panic!("ring creation must succeed");
    };
    assert!(
        ring.write_generation("doomed", 1, 10, b"alpha".to_vec())
            .is_ok()
    );
    assert!(
        ring.write_generation("doomed", 1, 20, b"beta".to_vec())
            .is_ok()
    );

    assert!(
        ring.replace_raw_generation_bytes("doomed", 2, b"BAD!".to_vec())
            .is_ok()
    );
    assert!(ring.truncate_generation("doomed", 1, 10).is_ok());

    let err = ring.recover_slot("doomed", 30);
    assert!(matches!(
        err,
        Err(SaveIntegrityRepairError::AllGenerationsCorrupted {
            inspected_count: 2,
            ..
        })
    ));
    assert_eq!(ring.audit_history().len(), 1);
    assert_eq!(
        ring.audit_history()[0].status,
        SaveRecoveryStatus::Unrecoverable
    );

    let Ok(valid) = SaveGenerationEnvelope::seal("edge", 1, 1, 5, b"ok".to_vec(), 128) else {
        panic!("seal must succeed");
    };
    let Ok(valid_bytes) = valid.encode_binary(128) else {
        panic!("encode must succeed");
    };

    let mut bad_magic = valid_bytes.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(matches!(
        SaveGenerationEnvelope::decode_binary(&bad_magic, 128),
        Err(SaveIntegrityRepairError::InvalidMagic { .. })
    ));

    let mut bad_version = valid_bytes.clone();
    bad_version[4..6].copy_from_slice(&(SAVE_GENERATION_ENVELOPE_VERSION + 7).to_le_bytes());
    assert!(matches!(
        SaveGenerationEnvelope::decode_binary(&bad_version, 128),
        Err(SaveIntegrityRepairError::UnsupportedEnvelopeVersion { .. })
    ));

    let mut bad_reserved = valid_bytes.clone();
    bad_reserved[6..8].copy_from_slice(&1_u16.to_le_bytes());
    assert!(matches!(
        SaveGenerationEnvelope::decode_binary(&bad_reserved, 128),
        Err(SaveIntegrityRepairError::NonZeroReservedField { actual: 1 })
    ));

    let mut declared_huge = valid_bytes.clone();
    declared_huge[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        SaveGenerationEnvelope::decode_binary(&declared_huge, 128),
        Err(SaveIntegrityRepairError::PayloadTooLarge { .. })
    ));

    let mut trailing = valid_bytes;
    trailing.push(0xFF);
    assert!(matches!(
        SaveGenerationEnvelope::decode_binary(&trailing, 128),
        Err(SaveIntegrityRepairError::TrailingBytes { .. })
    ));

    assert!(matches!(
        SaveGenerationRing::new(SaveRepairPolicy::new(0, 128)),
        Err(SaveIntegrityRepairError::InvalidPolicy { .. })
    ));
    assert!(matches!(
        SaveGenerationRing::new(SaveRepairPolicy::new(MAX_ALLOWED_GENERATIONS + 1, 128)),
        Err(SaveIntegrityRepairError::InvalidPolicy { .. })
    ));
    assert!(matches!(
        SaveGenerationEnvelope::from_ron_str("(unknown_field: 1)", 128),
        Err(SaveIntegrityRepairError::MalformedRon { .. })
    ));
    assert!(matches!(
        SaveGenerationRing::from_ron_str("not valid ron {{"),
        Err(SaveIntegrityRepairError::MalformedRon { .. })
    ));
}

#[test]
fn dual_run_recovery_and_canonical_ron_roundtrip_are_byte_identical() {
    let run_scenario = || {
        let policy = SaveRepairPolicy::new(4, 16 * 1024).with_required_schema_version(Some(3));
        let Ok(mut ring) = SaveGenerationRing::new(policy) else {
            panic!("ring init must succeed");
        };
        for tick in [10_u64, 20, 30, 40, 50] {
            assert!(
                ring.write_generation("slot_a", 3, tick, format!("payload_a_{tick}").into_bytes(),)
                    .is_ok()
            );
        }
        assert!(
            ring.write_generation("slot_b", 3, 55, b"payload_b_55".to_vec())
                .is_ok()
        );
        let Some(latest_len) = ring.raw_generation_bytes("slot_a", 5).map(<[u8]>::len) else {
            panic!("gen5 must exist");
        };
        assert!(
            ring.flip_generation_bit("slot_a", 5, latest_len - 1, 7)
                .is_ok()
        );
        let Ok(outcome) = ring.recover_slot("slot_a", 60) else {
            panic!("recovery must succeed");
        };
        let Ok(ring_ron) = ring.to_canonical_ron() else {
            panic!("ring canonical RON must succeed");
        };
        let Ok(report_ron) = outcome.report.to_canonical_ron() else {
            panic!("report canonical RON must succeed");
        };
        let Ok(env_ron) = outcome.envelope.to_canonical_ron() else {
            panic!("envelope canonical RON must succeed");
        };
        (
            ring.state_hash(),
            outcome.report.report_hash(),
            ring_ron,
            report_ron,
            env_ron,
            ring,
            outcome,
        )
    };

    let (hash_a, rep_hash_a, ring_ron_a, rep_ron_a, env_ron_a, ring_a, outcome_a) = run_scenario();
    let (hash_b, rep_hash_b, ring_ron_b, rep_ron_b, env_ron_b, ring_b, outcome_b) = run_scenario();

    assert_eq!(hash_a, hash_b);
    assert_eq!(rep_hash_a, rep_hash_b);
    assert_eq!(ring_ron_a, ring_ron_b);
    assert_eq!(rep_ron_a, rep_ron_b);
    assert_eq!(env_ron_a, env_ron_b);
    assert_eq!(ring_a, ring_b);
    assert_eq!(outcome_a, outcome_b);

    assert!(!ring_ron_a.contains('\r'));
    assert!(!rep_ron_a.contains('\r'));
    assert!(!env_ron_a.contains('\r'));

    let Ok(restored_ring) = SaveGenerationRing::from_ron_str(&ring_ron_a) else {
        panic!("ring RON roundtrip must succeed");
    };
    assert_eq!(restored_ring.state_hash(), hash_a);
    assert_eq!(restored_ring, ring_a);

    let Ok(restored_report) = unbound_engine_persist::SaveRecoveryReport::from_ron_str(&rep_ron_a)
    else {
        panic!("report RON roundtrip must succeed");
    };
    assert_eq!(restored_report.report_hash(), rep_hash_a);
    assert_eq!(restored_report, outcome_a.report);
}

#[test]
fn pie_participant_snapshot_reset_and_restore_zero_residue() {
    let policy = SaveRepairPolicy::new(3, 8192);
    let Ok(mut ring) = SaveGenerationRing::new(policy) else {
        panic!("ring creation must succeed");
    };
    assert_eq!(ring.participant_name(), "SaveGenerationRing");
    assert!(
        ring.write_generation("editor_slot", 1, 10, b"authored_baseline".to_vec())
            .is_ok()
    );
    let editor_hash = PieParticipant::state_hash(&ring);

    ring.capture_pie_snapshot();
    ring.reset_pie_state();
    assert!(ring.slot_names().is_empty());
    assert!(ring.audit_history().is_empty());
    assert_ne!(PieParticipant::state_hash(&ring), editor_hash);

    assert!(
        ring.write_generation("pie_playtest_slot", 1, 100, b"playtest_1".to_vec())
            .is_ok()
    );
    assert!(
        ring.write_generation("pie_playtest_slot", 1, 200, b"playtest_2".to_vec())
            .is_ok()
    );
    assert!(
        ring.flip_generation_bit("pie_playtest_slot", 2, 16, 1)
            .is_ok()
    );
    assert!(ring.recover_slot("pie_playtest_slot", 250).is_ok());
    assert_eq!(ring.total_quarantined_count(), 1);
    assert_eq!(ring.audit_history().len(), 1);

    ring.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&ring), editor_hash);
    assert_eq!(ring.total_quarantined_count(), 0);
    assert!(ring.audit_history().is_empty());
    assert_eq!(ring.generation_seqs("editor_slot"), vec![1]);
    assert!(!ring.slot_names().contains("pie_playtest_slot"));
}
