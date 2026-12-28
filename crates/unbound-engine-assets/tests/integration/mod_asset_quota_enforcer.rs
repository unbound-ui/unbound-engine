use std::collections::BTreeSet;

use unbound_engine_assets::{
    MAX_ACTIVE_MODS, ModAssetMountEntry, ModAssetQuotaEnforcer, ModAssetQuotaError, ModQuotaPolicy,
    QuotaViolationKind, normalize_mod_virtual_path,
};
use unbound_engine_core::PieParticipant;

fn digest(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn entry(path: &str, size_bytes: u64, seed: u8) -> ModAssetMountEntry {
    ModAssetMountEntry::new(path, size_bytes, digest(seed))
}

#[test]
fn rejects_reserved_namespaces_and_path_traversal_deterministically() {
    let policy = ModQuotaPolicy::default().with_extra_reserved_prefix("custom/locked");
    let mut enforcer = ModAssetQuotaEnforcer::try_new(policy).expect("valid policy");

    let entries = vec![
        entry("textures/hero.png", 1024, 1),
        entry("engine/internal/boot.ron", 128, 2),
        entry("ENGINE\\INTERNAL\\shaders\\core.slang", 256, 3),
        entry("meta/package-manifest.json", 64, 4),
        entry("crash-bundle/dump.bin", 512, 5),
        entry("custom/locked/secret.dat", 32, 6),
        entry("../escape/evil.png", 16, 7),
        entry("textures/../../escape.png", 16, 8),
        entry("/etc/passwd", 16, 9),
        entry("\\windows\\system32\\cmd.exe", 16, 10),
        entry("C:\\Users\\admin\\mod.bin", 16, 11),
        entry("", 16, 12),
        entry("textures/bad\0name.png", 16, 13),
        entry("textures/wild*.png", 16, 14),
    ];

    let err = enforcer
        .register_mod("mod.security.test", &entries)
        .expect_err("must reject reserved namespaces and traversal");

    let ModAssetQuotaError::QuotaRejected { report } = err else {
        panic!("expected QuotaRejected, got {err:?}");
    };
    assert!(!report.is_admitted());
    assert!(!report.dry_run);
    assert_eq!(enforcer.active_mod_count(), 0);

    // Verify deterministic sorting by (mod_id ASC, path ASC, violation_kind ASC).
    for pair in report.violations.windows(2) {
        let left = (&pair[0].mod_id, &pair[0].path, pair[0].violation_kind);
        let right = (&pair[1].mod_id, &pair[1].path, pair[1].violation_kind);
        assert!(
            left <= right,
            "violations out of order: {left:?} > {right:?}"
        );
    }

    let reserved_paths: BTreeSet<&str> = report
        .violations
        .iter()
        .filter(|v| v.violation_kind == QuotaViolationKind::ReservedNamespace)
        .map(|v| v.path.as_str())
        .collect();
    assert!(reserved_paths.contains("engine/internal/boot.ron"));
    assert!(reserved_paths.contains("ENGINE/INTERNAL/shaders/core.slang"));
    assert!(reserved_paths.contains("meta/package-manifest.json"));
    assert!(reserved_paths.contains("crash-bundle/dump.bin"));
    assert!(reserved_paths.contains("custom/locked/secret.dat"));

    let traversal_count = report
        .violations
        .iter()
        .filter(|v| v.violation_kind == QuotaViolationKind::PathTraversal)
        .count();
    assert_eq!(traversal_count, 8);

    // Normal path normalization check.
    assert_eq!(
        normalize_mod_virtual_path("./textures\\ui//icon.png").expect("valid path"),
        "textures/ui/icon.png"
    );
}

#[test]
fn enforces_max_active_mods_ceiling_of_99_and_releases_slot_on_unload() {
    assert_eq!(MAX_ACTIVE_MODS, 99);

    // Policy requesting > 99 active mods is rejected by try_new and safely clamped by new.
    let over_policy = ModQuotaPolicy {
        max_active_mods: 120,
        ..ModQuotaPolicy::default()
    };
    assert_eq!(
        ModAssetQuotaEnforcer::try_new(over_policy.clone()).unwrap_err(),
        ModAssetQuotaError::InvalidPolicyActiveModLimit {
            requested: 120,
            max_allowed: 99,
        }
    );
    let clamped = ModAssetQuotaEnforcer::new(over_policy);
    assert_eq!(clamped.policy().max_active_mods, 99);

    let mut enforcer = ModAssetQuotaEnforcer::default();
    for idx in 0..MAX_ACTIVE_MODS {
        let mod_id = format!("mod.pack.{idx:03}");
        let report = enforcer
            .register_mod(&mod_id, &[entry("assets/item.ron", 64, idx as u8)])
            .expect("within 99 active mods");
        assert!(report.is_admitted());
    }
    assert_eq!(enforcer.active_mod_count(), 99);

    // 100th mod must be rejected with ActiveModLimitExceeded.
    let err = enforcer
        .register_mod("mod.pack.overflow", &[entry("assets/item.ron", 64, 99)])
        .expect_err("100th mod must fail");
    let ModAssetQuotaError::QuotaRejected { report } = err else {
        panic!("expected QuotaRejected, got {err:?}");
    };
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.violation_kind == QuotaViolationKind::ActiveModLimitExceeded)
    );
    assert_eq!(enforcer.active_mod_count(), 99);

    // Unloading one mod frees a slot and quota.
    let unloaded = enforcer
        .unload_mod("mod.pack.000")
        .expect("unload existing mod");
    assert_eq!(unloaded.file_count, 1);
    assert_eq!(unloaded.total_bytes, 64);
    assert_eq!(enforcer.active_mod_count(), 98);

    let report = enforcer
        .register_mod("mod.pack.overflow", &[entry("assets/item.ron", 64, 99)])
        .expect("now within 99 active mods");
    assert!(report.is_admitted());
    assert_eq!(enforcer.active_mod_count(), 99);
}

#[test]
fn dry_run_preflight_has_zero_side_effects() {
    let policy = ModQuotaPolicy {
        max_files_per_mod: 2,
        max_single_file_bytes: 100,
        max_total_bytes_per_mod: 150,
        max_active_mods: 4,
        extra_reserved_prefixes: BTreeSet::new(),
    };
    let mut enforcer = ModAssetQuotaEnforcer::try_new(policy).expect("valid policy");
    enforcer
        .register_mod("mod.base", &[entry("a.bin", 50, 1)])
        .expect("admit base");

    let hash_before = enforcer.state_hash();
    let ledger_before = enforcer.violation_ledger().to_vec();

    // Dry-run valid batch.
    let ok_report = enforcer
        .preflight_mod_mount("mod.preview.ok", &[entry("b.bin", 80, 2)])
        .expect("preflight returns report");
    assert!(ok_report.dry_run);
    assert!(ok_report.is_admitted());
    assert_eq!(enforcer.active_mod_count(), 1);
    assert_eq!(enforcer.state_hash(), hash_before);
    assert_eq!(enforcer.violation_ledger(), ledger_before.as_slice());

    // Dry-run violating batch must also leave state and ledger completely untouched.
    let bad_report = enforcer
        .preflight_mod_mount(
            "mod.preview.bad",
            &[
                entry("engine/internal/x.bin", 200, 3),
                entry("c.bin", 90, 4),
                entry("d.bin", 90, 5),
            ],
        )
        .expect("preflight returns report without error");
    assert!(bad_report.dry_run);
    assert!(!bad_report.is_admitted());
    assert!(!bad_report.violations.is_empty());
    assert_eq!(enforcer.active_mod_count(), 1);
    assert_eq!(enforcer.state_hash(), hash_before);
    assert_eq!(enforcer.violation_ledger(), ledger_before.as_slice());
}

#[test]
fn handles_u64_max_overflow_zero_quotas_and_error_edges_without_panic() {
    // 1. u64::MAX accumulation overflow without panic.
    let overflow_policy = ModQuotaPolicy {
        max_files_per_mod: 10,
        max_single_file_bytes: u64::MAX,
        max_total_bytes_per_mod: u64::MAX,
        max_active_mods: 10,
        extra_reserved_prefixes: BTreeSet::new(),
    };
    let mut overflow_enforcer =
        ModAssetQuotaEnforcer::try_new(overflow_policy).expect("valid policy");
    let err = overflow_enforcer
        .register_mod(
            "mod.overflow",
            &[
                entry("part1.pak", u64::MAX - 10, 1),
                entry("part2.pak", 25, 2),
            ],
        )
        .expect_err("u64::MAX overflow must be rejected");
    let ModAssetQuotaError::QuotaRejected { report } = err else {
        panic!("expected QuotaRejected, got {err:?}");
    };
    assert_eq!(report.projected_total_bytes, u64::MAX);
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.violation_kind == QuotaViolationKind::TotalBytesExceeded)
    );

    // 2. Zero-quota policy rejects safely without panic.
    let zero_policy = ModQuotaPolicy {
        max_files_per_mod: 0,
        max_single_file_bytes: 0,
        max_total_bytes_per_mod: 0,
        max_active_mods: 0,
        extra_reserved_prefixes: BTreeSet::new(),
    };
    let mut zero_enforcer = ModAssetQuotaEnforcer::try_new(zero_policy).expect("valid zero policy");
    let err = zero_enforcer
        .register_mod("mod.zero", &[entry("a.bin", 1, 1)])
        .expect_err("zero policy must reject");
    let ModAssetQuotaError::QuotaRejected { report } = err else {
        panic!("expected QuotaRejected, got {err:?}");
    };
    let kinds: BTreeSet<QuotaViolationKind> =
        report.violations.iter().map(|v| v.violation_kind).collect();
    assert!(kinds.contains(&QuotaViolationKind::ActiveModLimitExceeded));
    assert!(kinds.contains(&QuotaViolationKind::SingleFileTooLarge));
    assert!(kinds.contains(&QuotaViolationKind::FileCountExceeded));
    assert!(kinds.contains(&QuotaViolationKind::TotalBytesExceeded));

    // 3. Empty mod_id, invalid mod_id, duplicate registration, and unloading nonexistent mod.
    let mut enforcer = ModAssetQuotaEnforcer::default();
    assert_eq!(
        enforcer
            .register_mod("", &[entry("a.bin", 1, 1)])
            .unwrap_err(),
        ModAssetQuotaError::EmptyModId
    );
    assert_eq!(
        enforcer
            .preflight_mod_mount("   ", &[entry("a.bin", 1, 1)])
            .unwrap_err(),
        ModAssetQuotaError::EmptyModId
    );
    assert!(matches!(
        enforcer.register_mod("mod\nnewline", &[entry("a.bin", 1, 1)]),
        Err(ModAssetQuotaError::InvalidModId { .. })
    ));
    assert!(matches!(
        enforcer.unload_mod("mod.missing"),
        Err(ModAssetQuotaError::ModNotFound { .. })
    ));

    enforcer
        .register_mod("mod.dup", &[entry("a.bin", 10, 1)])
        .expect("first register ok");
    assert_eq!(
        enforcer
            .register_mod("mod.dup", &[entry("b.bin", 10, 2)])
            .unwrap_err(),
        ModAssetQuotaError::ModAlreadyRegistered {
            mod_id: String::from("mod.dup"),
        }
    );

    // Incremental update on existing mod updates size and file count accurately.
    let inc = enforcer
        .mount_mod_incremental("mod.dup", &[entry("a.bin", 25, 3), entry("b.bin", 15, 4)])
        .expect("incremental mount ok");
    assert_eq!(inc.projected_file_count, 2);
    assert_eq!(inc.projected_total_bytes, 40);
    assert_eq!(enforcer.total_mounted_files(), 2);
    assert_eq!(enforcer.total_mounted_bytes(), 40);
}

#[test]
fn dual_run_state_hash_is_deterministic_and_pie_restore_leaves_zero_residue() {
    let policy = ModQuotaPolicy::default()
        .with_extra_reserved_prefix("internal/dev")
        .with_extra_reserved_prefix("audio/engine_core");

    let mut run_a = ModAssetQuotaEnforcer::try_new(policy.clone()).expect("valid policy");
    let mut run_b = ModAssetQuotaEnforcer::try_new(policy).expect("valid policy");

    // Register in opposite orders across two independent runs.
    run_a
        .register_mod(
            "mod.alpha",
            &[
                entry("textures/a.png", 100, 1),
                entry("meshes/b.glb", 200, 2),
            ],
        )
        .expect("run_a alpha");
    run_a
        .register_mod("mod.beta", &[entry("audio/sfx.wav", 300, 3)])
        .expect("run_a beta");

    run_b
        .register_mod("mod.beta", &[entry("audio/sfx.wav", 300, 3)])
        .expect("run_b beta");
    run_b
        .register_mod(
            "mod.alpha",
            &[
                entry("meshes/b.glb", 200, 2),
                entry("textures/a.png", 100, 1),
            ],
        )
        .expect("run_b alpha");

    assert_eq!(run_a.state_hash(), run_b.state_hash());

    // PIE session: capture -> mutate with temp mods & violations -> reset -> restore.
    let baseline_hash = run_a.state_hash();
    assert_eq!(
        run_a.participant_name(),
        "unbound_engine_assets::ModAssetQuotaEnforcer"
    );

    run_a.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&run_a), baseline_hash);

    run_a
        .register_mod("mod.pie.transient", &[entry("tmp/pie.bin", 512, 9)])
        .expect("transient pie mod");
    let _ = run_a.register_mod("mod.pie.bad", &[entry("engine/internal/hack.bin", 8, 10)]);
    assert_ne!(PieParticipant::state_hash(&run_a), baseline_hash);
    assert_eq!(run_a.active_mod_count(), 3);
    assert!(!run_a.violation_ledger().is_empty());

    run_a.reset_pie_state();
    assert_eq!(run_a.active_mod_count(), 0);
    assert!(run_a.violation_ledger().is_empty());

    run_a.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&run_a), baseline_hash);
    assert_eq!(run_a.active_mod_count(), 2);
    assert!(run_a.mod_usage("mod.pie.transient").is_none());
    assert!(run_a.violation_ledger().is_empty());
}
