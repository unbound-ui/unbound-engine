use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{
    DryrunBlockReason, DryrunPolicy, DryrunValidatorError, DryrunVerdict, MigrationFieldChange,
    MigrationFieldChangeKind, MigrationStepSpec, RollbackRiskLevel,
    SAVE_MIGRATION_DRYRUN_VALIDATOR_STATE_DOMAIN, SaveMigrationDryrunValidator,
};

#[test]
fn dryrun_selects_shortest_path_and_handles_noop_and_saturating_bytes() {
    let mut validator = SaveMigrationDryrunValidator::new();
    assert!(
        validator
            .register_step(MigrationStepSpec::new(
                1,
                2,
                true,
                2048,
                vec![MigrationFieldChange::new(
                    "world.seed",
                    MigrationFieldChangeKind::DefaultBackfilled,
                    false,
                )],
            ))
            .is_ok()
    );
    assert!(
        validator
            .register_step(MigrationStepSpec::new(
                2,
                3,
                true,
                4096,
                vec![MigrationFieldChange::new(
                    "player.loadout",
                    MigrationFieldChangeKind::Added,
                    false,
                )],
            ))
            .is_ok()
    );
    assert!(
        validator
            .register_step(MigrationStepSpec::new(
                3,
                4,
                true,
                1024,
                vec![MigrationFieldChange::new(
                    "quest.journal",
                    MigrationFieldChangeKind::Renamed,
                    false,
                )],
            ))
            .is_ok()
    );
    assert!(
        validator
            .register_step(MigrationStepSpec::new(
                1,
                3,
                true,
                3072,
                vec![MigrationFieldChange::new(
                    "player.loadout",
                    MigrationFieldChangeKind::Added,
                    false,
                )],
            ))
            .is_ok()
    );

    let noop = validator.dryrun(2, 2, 0);
    assert_eq!(noop.verdict, DryrunVerdict::Approved);
    assert_eq!(noop.risk_level, RollbackRiskLevel::None);
    assert_eq!(noop.path_versions, vec![2]);
    assert!(noop.steps.is_empty());
    assert_eq!(noop.total_required_reserve_bytes, 0);

    let report = validator.dryrun(1, 4, 8192);
    assert_eq!(report.verdict, DryrunVerdict::Approved);
    assert_eq!(report.risk_level, RollbackRiskLevel::Low);
    assert_eq!(report.path_versions, vec![1, 3, 4]);
    assert_eq!(report.steps.len(), 2);
    assert_eq!(report.total_required_reserve_bytes, 4096);
    assert_eq!(report.peak_step_reserve_bytes, 3072);
    assert_eq!(report.remaining_bytes_after_reserve, 4096);

    let mut overflow_validator = SaveMigrationDryrunValidator::new();
    assert!(
        overflow_validator
            .register_step(MigrationStepSpec::new(10, 11, true, u64::MAX, Vec::new()))
            .is_ok()
    );
    assert!(
        overflow_validator
            .register_step(MigrationStepSpec::new(11, 12, true, 512, Vec::new()))
            .is_ok()
    );
    let max_report = overflow_validator.dryrun(10, 12, u64::MAX);
    assert_eq!(max_report.verdict, DryrunVerdict::Approved);
    assert_eq!(max_report.total_required_reserve_bytes, u64::MAX);
    assert_eq!(max_report.remaining_bytes_after_reserve, 0);
}

#[test]
fn dryrun_risk_escalation_and_policy_enforcement() {
    let mut validator = SaveMigrationDryrunValidator::new();
    assert!(
        validator
            .register_step(MigrationStepSpec::new(
                1,
                2,
                true,
                1024,
                vec![MigrationFieldChange::new(
                    "stats.precision",
                    MigrationFieldChangeKind::TypeChanged,
                    true,
                )],
            ))
            .is_ok()
    );
    assert!(
        validator
            .register_step(MigrationStepSpec::new(2, 3, false, 2048, Vec::new()))
            .is_ok()
    );
    assert!(
        validator
            .register_step(MigrationStepSpec::new(3, 4, false, 1024, Vec::new()))
            .is_ok()
    );

    let lossy_reversible = validator.dryrun(1, 2, 4096);
    assert_eq!(
        lossy_reversible.verdict,
        DryrunVerdict::ApprovedWithWarnings
    );
    assert_eq!(lossy_reversible.risk_level, RollbackRiskLevel::Medium);
    assert!(lossy_reversible.irreversible_step_edges.is_empty());
    assert_eq!(lossy_reversible.lossy_change_count, 1);

    let single_irreversible = validator.dryrun(2, 3, 4096);
    assert_eq!(
        single_irreversible.verdict,
        DryrunVerdict::ApprovedWithWarnings
    );
    assert_eq!(single_irreversible.risk_level, RollbackRiskLevel::Medium);
    assert_eq!(single_irreversible.irreversible_step_edges, vec![(2, 3)]);

    let multi_irreversible = validator.dryrun(2, 4, 8192);
    assert_eq!(
        multi_irreversible.verdict,
        DryrunVerdict::ApprovedWithWarnings
    );
    assert_eq!(multi_irreversible.risk_level, RollbackRiskLevel::High);
    assert_eq!(
        multi_irreversible.irreversible_step_edges,
        vec![(2, 3), (3, 4)]
    );

    let hop_blocked = validator.dryrun_with_policy(
        1,
        4,
        16_384,
        DryrunPolicy {
            allow_irreversible: true,
            max_hops: Some(2),
        },
    );
    assert_eq!(hop_blocked.verdict, DryrunVerdict::Blocked);
    assert_eq!(hop_blocked.risk_level, RollbackRiskLevel::Blocked);
    assert_eq!(
        hop_blocked.block_reasons,
        vec![DryrunBlockReason::MaxHopsExceeded {
            actual_hops: 3,
            max_hops: 2,
        }]
    );
}

#[test]
fn dryrun_rejects_broken_chains_cycles_and_invalid_steps() {
    let mut validator = SaveMigrationDryrunValidator::new();
    assert_eq!(
        validator.register_step(MigrationStepSpec::new(5, 5, true, 0, Vec::new())),
        Err(DryrunValidatorError::SelfLoopStep { version: 5 })
    );
    assert!(
        validator
            .register_step(MigrationStepSpec::new(1, 2, true, 256, Vec::new()))
            .is_ok()
    );
    assert!(
        validator
            .register_step(MigrationStepSpec::new(2, 1, true, 256, Vec::new()))
            .is_ok()
    );

    assert!(validator.has_cycle());
    let cycle_report = validator.dryrun(1, 3, 4096);
    assert_eq!(cycle_report.verdict, DryrunVerdict::Blocked);
    assert_eq!(
        cycle_report.block_reasons,
        vec![DryrunBlockReason::CycleDetected {
            cycle_versions: vec![1, 2, 1],
        }]
    );

    let removed = validator.remove_step(2, 1);
    assert!(removed.is_some());
    assert!(!validator.has_cycle());

    let broken_report = validator.dryrun(1, 3, 4096);
    assert_eq!(broken_report.verdict, DryrunVerdict::Blocked);
    assert_eq!(
        broken_report.block_reasons,
        vec![DryrunBlockReason::DisconnectedPath {
            stuck_at_version: 2,
            target_version: 3,
        }]
    );
}

#[test]
fn dryrun_dual_run_determinism_and_pie_zero_residue() {
    assert_eq!(
        SAVE_MIGRATION_DRYRUN_VALIDATOR_STATE_DOMAIN,
        b"unbound.persist.save_migration_dryrun_validator.v1"
    );

    let mut validator_a = SaveMigrationDryrunValidator::new();
    let mut validator_b = SaveMigrationDryrunValidator::new();
    let fresh_hash = validator_a.state_hash();
    assert_eq!(fresh_hash, validator_b.state_hash());

    let s1 = MigrationStepSpec::new(
        1,
        2,
        true,
        1024,
        vec![
            MigrationFieldChange::new("b.field", MigrationFieldChangeKind::Added, false),
            MigrationFieldChange::new("a.field", MigrationFieldChangeKind::Renamed, false),
        ],
    );
    let s2 = MigrationStepSpec::new(
        2,
        3,
        false,
        2048,
        vec![MigrationFieldChange::new(
            "legacy.flags",
            MigrationFieldChangeKind::Removed,
            true,
        )],
    );

    assert!(validator_a.register_step(s1.clone()).is_ok());
    assert!(validator_a.register_step(s2.clone()).is_ok());

    assert!(validator_b.register_step(s2).is_ok());
    assert!(
        validator_b
            .register_step(MigrationStepSpec::new(
                1,
                2,
                true,
                1024,
                vec![
                    MigrationFieldChange::new("a.field", MigrationFieldChangeKind::Renamed, false),
                    MigrationFieldChange::new("b.field", MigrationFieldChangeKind::Added, false),
                    MigrationFieldChange::new("b.field", MigrationFieldChangeKind::Added, false),
                ],
            ))
            .is_ok()
    );

    let baseline_hash = validator_a.state_hash();
    assert_eq!(baseline_hash, validator_b.state_hash());
    assert_ne!(baseline_hash, fresh_hash);

    let report_a = validator_a.dryrun(1, 3, 4096);
    let report_b = validator_b.dryrun(1, 3, 4096);
    assert_eq!(report_a, report_b);

    validator_a.capture_pie_snapshot();
    assert!(
        validator_a
            .register_step(MigrationStepSpec::new(3, 4, true, 512, Vec::new()))
            .is_ok()
    );
    assert_ne!(validator_a.state_hash(), baseline_hash);

    validator_a.reset_pie_state();
    assert!(validator_a.is_empty());
    assert_eq!(validator_a.state_hash(), fresh_hash);

    validator_a.restore_pie_snapshot();
    assert_eq!(validator_a.step_count(), 2);
    assert_eq!(validator_a.state_hash(), baseline_hash);
    assert_eq!(validator_a.dryrun(1, 3, 4096), report_b);

    validator_a.restore_pie_snapshot();
    assert!(validator_a.is_empty());
    assert_eq!(validator_a.state_hash(), fresh_hash);
}
