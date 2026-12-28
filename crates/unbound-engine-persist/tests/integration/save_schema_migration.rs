use std::collections::BTreeMap;
use std::fs;

use tempfile::TempDir;
use unbound_engine_core::PieParticipant;
use unbound_engine_persist::{
    ATOMIC_UPGRADE_BACKUP_SUFFIX, ATOMIC_UPGRADE_STAGE_SUFFIX, AtomicUpgradeVerifier,
    PieWriteGuardMode, PieWritePolicy, SaveFieldValue, SaveMigrationOperationKind,
    SaveSchemaMigrationPieGuard, SchemaDocument, SchemaFieldSpec, SchemaMigrationError,
    SchemaMigrationGraph, SchemaSpec, UnknownFieldPolicy, UpgradeFaultPoint, UpgradePhase,
    apply_compatibility_policy, check_pie_write_compatibility, deserialize_schema_document,
    migrate_document_with_policy, serialize_canonical_lf, verify_canonical_lf,
    verify_dual_run_migration_determinism,
};

fn build_linear_and_branch_graph() -> SchemaMigrationGraph {
    let mut graph = SchemaMigrationGraph::new();
    assert!(
        graph
            .register_linear(1, "v1_to_v2_add_hp", |doc| {
                let mut next = doc.clone();
                next.fields
                    .insert(String::from("hp"), SaveFieldValue::Uint(100));
                Ok(next)
            })
            .is_ok()
    );
    assert!(
        graph
            .register_linear(2, "v2_to_v3_rename_score", |doc| {
                let mut next = doc.clone();
                let score = next
                    .fields
                    .remove("score")
                    .unwrap_or(SaveFieldValue::Int(0));
                next.fields.insert(String::from("total_score"), score);
                Ok(next)
            })
            .is_ok()
    );
    assert!(
        graph
            .register_linear(3, "v3_to_v4_add_region", |doc| {
                let mut next = doc.clone();
                next.fields.insert(
                    String::from("region"),
                    SaveFieldValue::Text(String::from("origin")),
                );
                Ok(next)
            })
            .is_ok()
    );
    graph
}

fn spec_v4() -> SchemaSpec {
    SchemaSpec::new(4)
        .with_field(SchemaFieldSpec::required("player", None))
        .with_field(SchemaFieldSpec::required(
            "hp",
            Some(SaveFieldValue::Uint(50)),
        ))
        .with_field(SchemaFieldSpec::required(
            "total_score",
            Some(SaveFieldValue::Int(0)),
        ))
        .with_field(SchemaFieldSpec::required(
            "region",
            Some(SaveFieldValue::Text(String::from("fallback"))),
        ))
}

#[test]
fn bfs_shortest_path_validation_cycles_and_missing_steps() {
    let mut graph = build_linear_and_branch_graph();
    let Ok(linear_plan) = graph.plan_shortest_path(1, 4) else {
        panic!("expected linear plan v1->v4");
    };
    assert_eq!(linear_plan.version_path, vec![1, 2, 3, 4]);
    assert_eq!(linear_plan.hop_count(), 3);

    assert!(
        graph
            .register_edge(1, 3, "v1_jump_v3", |doc| {
                let mut next = doc.clone();
                next.fields
                    .insert(String::from("hp"), SaveFieldValue::Uint(100));
                let score = next
                    .fields
                    .remove("score")
                    .unwrap_or(SaveFieldValue::Int(0));
                next.fields.insert(String::from("total_score"), score);
                Ok(next)
            })
            .is_ok()
    );
    let Ok(short_plan) = graph.plan_shortest_path(1, 4) else {
        panic!("expected shortest plan v1->v3->v4");
    };
    assert_eq!(short_plan.version_path, vec![1, 3, 4]);
    assert_eq!(short_plan.hop_count(), 2);

    assert!(graph.validate_range(1, 4).is_ok());
    assert!(matches!(
        graph.plan_shortest_path(1, 99),
        Err(SchemaMigrationError::MissingStep { from: 1, to: 99 })
    ));
    assert!(matches!(
        graph.register_edge(1, 3, "duplicate", |doc| Ok(doc.clone())),
        Err(SchemaMigrationError::DuplicateEdge { from: 1, to: 3 })
    ));
    assert!(matches!(
        graph.register_edge(2, 2, "self", |doc| Ok(doc.clone())),
        Err(SchemaMigrationError::SelfLoopEdge { version: 2 })
    ));

    let mut cyclic = SchemaMigrationGraph::new();
    assert!(
        cyclic
            .register_edge(1, 2, "a", |doc| Ok(doc.clone()))
            .is_ok()
    );
    assert!(
        cyclic
            .register_edge(2, 3, "b", |doc| Ok(doc.clone()))
            .is_ok()
    );
    assert!(
        cyclic
            .register_edge(3, 1, "c", |doc| Ok(doc.clone()))
            .is_ok()
    );
    assert!(matches!(
        cyclic.detect_cycles(),
        Err(SchemaMigrationError::CycleDetected { .. })
    ));
}

#[test]
fn forward_compatible_downgrade_and_unknown_field_policies() {
    let mut meta = BTreeMap::new();
    meta.insert(
        String::from("build"),
        SaveFieldValue::Text(String::from("v5")),
    );
    let future_doc = SchemaDocument::new(5)
        .with_field("player", SaveFieldValue::Text(String::from("kai")))
        .with_field("hp", SaveFieldValue::Uint(200))
        .with_field("future_meta", SaveFieldValue::Map(meta));

    let target = spec_v4();
    assert!(matches!(
        apply_compatibility_policy(&future_doc, &target, UnknownFieldPolicy::Strict),
        Err(SchemaMigrationError::DowngradeDisallowed { from: 5, to: 4 })
    ));

    let Ok((preserved, preserved_report)) =
        apply_compatibility_policy(&future_doc, &target, UnknownFieldPolicy::PreserveUnknown)
    else {
        panic!("preserve unknown policy should succeed on downgrade");
    };
    assert!(preserved_report.downgraded);
    assert_eq!(preserved.schema_version, 4);
    assert!(preserved.unknown_fields.contains_key("future_meta"));
    assert_eq!(
        preserved.fields.get("total_score"),
        Some(&SaveFieldValue::Int(0))
    );
    assert_eq!(
        preserved.fields.get("region"),
        Some(&SaveFieldValue::Text(String::from("fallback")))
    );

    let Ok((fallback, fallback_report)) =
        apply_compatibility_policy(&future_doc, &target, UnknownFieldPolicy::FallbackDefaults)
    else {
        panic!("fallback defaults policy should succeed on downgrade");
    };
    assert!(fallback_report.downgraded);
    assert_eq!(
        fallback_report.dropped_unknown_keys,
        vec![String::from("future_meta")]
    );
    assert!(fallback.unknown_fields.is_empty());

    let strict_graph = build_linear_and_branch_graph();
    let doc_with_unknown = SchemaDocument::new(1)
        .with_field("player", SaveFieldValue::Text(String::from("lin")))
        .with_field("score", SaveFieldValue::Int(42))
        .with_unknown_field("extra_mod_key", SaveFieldValue::Bool(true));
    assert!(matches!(
        migrate_document_with_policy(
            &doc_with_unknown,
            &target,
            &strict_graph,
            UnknownFieldPolicy::Strict
        ),
        Err(SchemaMigrationError::UnknownFieldRejected { .. })
    ));
}

#[test]
fn filesystem_atomic_upgrade_fault_injection_and_lossless_rollback() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create tempdir");
    };
    let save_path = temp_dir.path().join("slot0.ron");
    let source_doc = SchemaDocument::new(1)
        .with_field("player", SaveFieldValue::Text(String::from("nova")))
        .with_field("score", SaveFieldValue::Int(777));
    let Ok(source_lf) = serialize_canonical_lf(&source_doc) else {
        panic!("source canonical lf serialize failed");
    };
    assert!(verify_canonical_lf(&source_lf));
    assert!(fs::write(&save_path, source_lf.as_bytes()).is_ok());

    let graph = build_linear_and_branch_graph();
    let target = spec_v4();
    let verifier = AtomicUpgradeVerifier::new();

    for fault in [
        UpgradeFaultPoint::AfterPreflight,
        UpgradeFaultPoint::DuringStageWrite,
        UpgradeFaultPoint::StageDigestMismatch,
        UpgradeFaultPoint::CommitRenameFailure,
        UpgradeFaultPoint::AfterCommitVerificationMismatch,
    ] {
        let res = verifier.upgrade_file(
            &save_path,
            &target,
            &graph,
            UnknownFieldPolicy::Strict,
            fault,
        );
        assert!(res.is_err());
        let Ok(after_bytes) = fs::read(&save_path) else {
            panic!("save file missing after rollback");
        };
        assert_eq!(after_bytes, source_lf.as_bytes());
        let stage_path = format!("{}{ATOMIC_UPGRADE_STAGE_SUFFIX}", save_path.display());
        let backup_path = format!("{}{ATOMIC_UPGRADE_BACKUP_SUFFIX}", save_path.display());
        assert!(!fs::exists(&stage_path).unwrap_or(false));
        assert!(!fs::exists(&backup_path).unwrap_or(false));
    }

    let Ok(report) = verifier.upgrade_file(
        &save_path,
        &target,
        &graph,
        UnknownFieldPolicy::Strict,
        UpgradeFaultPoint::None,
    ) else {
        panic!("clean filesystem atomic upgrade should succeed");
    };
    assert!(report.committed);
    assert!(!report.rolled_back);
    assert_eq!(report.from_version, 1);
    assert_eq!(report.to_version, 4);
    assert_eq!(report.staged_digest_hex, report.verified_digest_hex);
    assert_eq!(
        report.phase_trace,
        vec![
            UpgradePhase::Preflight,
            UpgradePhase::Stage,
            UpgradePhase::DigestVerify,
            UpgradePhase::Commit,
        ]
    );

    let Ok(upgraded_text) = fs::read_to_string(&save_path) else {
        panic!("failed to read upgraded file");
    };
    assert!(verify_canonical_lf(&upgraded_text));
    let Ok(upgraded_doc) = deserialize_schema_document(&upgraded_text) else {
        panic!("failed to parse upgraded document");
    };
    assert_eq!(upgraded_doc.schema_version, 4);
    assert_eq!(
        upgraded_doc.fields.get("total_score"),
        Some(&SaveFieldValue::Int(777))
    );
    assert_eq!(
        upgraded_doc.fields.get("region"),
        Some(&SaveFieldValue::Text(String::from("origin")))
    );
}

#[test]
fn dual_run_determinism_and_pie_write_intercept_integration() {
    let graph = build_linear_and_branch_graph();
    let target = spec_v4();
    let input = SchemaDocument::new(1)
        .with_field("player", SaveFieldValue::Text(String::from("zephyr")))
        .with_field("score", SaveFieldValue::Int(1234));

    let Ok(proof) =
        verify_dual_run_migration_determinism(&input, &target, &graph, UnknownFieldPolicy::Strict)
    else {
        panic!("dual run proof should succeed");
    };
    assert!(proof.deterministic);
    assert_eq!(proof.first_digest_hex, proof.second_digest_hex);
    assert!(!proof.canonical_lf_text.contains('\r'));
    assert!(proof.canonical_lf_text.ends_with('\n'));

    assert!(
        check_pie_write_compatibility(
            PieWriteGuardMode::Editing,
            PieWritePolicy::BlockAll,
            SaveMigrationOperationKind::DiskUpgrade,
        )
        .is_ok()
    );
    assert!(matches!(
        check_pie_write_compatibility(
            PieWriteGuardMode::PlayInEditor,
            PieWritePolicy::AllowDryRunOnly,
            SaveMigrationOperationKind::DiskUpgrade,
        ),
        Err(SchemaMigrationError::PieWriteBlocked { .. })
    ));

    let mut guard = SaveSchemaMigrationPieGuard::new(
        PieWriteGuardMode::PlayInEditor,
        PieWritePolicy::AllowDryRunOnly,
    );
    let initial_hash = guard.state_hash();
    guard.capture_pie_snapshot();
    assert!(
        guard
            .guard_operation(SaveMigrationOperationKind::DryRunPreflight)
            .is_ok()
    );
    assert!(
        guard
            .guard_operation(SaveMigrationOperationKind::DiskUpgrade)
            .is_err()
    );
    assert_eq!(guard.blocked_attempt_count(), 1);
    assert_ne!(guard.state_hash(), initial_hash);
    guard.restore_pie_snapshot();
    assert_eq!(guard.blocked_attempt_count(), 0);
    assert_eq!(guard.state_hash(), initial_hash);
}
