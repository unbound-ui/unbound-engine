use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    MOD_MANIFEST_SCHEMA_VERSION, MOD_RESOLVE_PLAN_SCHEMA_VERSION, ModCapability,
    ModConstraintStrength, ModDependency, ModGameCompat, ModId, ModIntegrityAlgorithm,
    ModIntegrityManifest, ModLoadOrder, ModLoadOrderConstraint, ModLoadPlan, ModManifest,
    ModResolveDiagnosticCode, ModResolveInput, ModResolveOptions, ModResolveSeverity, ModSemVer,
    ModValidationOptions, resolve_mod_manifests, resolve_mod_plan,
};

fn build_manifest(
    id: &str,
    version: ModSemVer,
    engine_compat: &str,
    deps: &[(&str, &str, bool, ModLoadOrder)],
    conflicts: &[&str],
) -> ModManifest {
    let mut dependencies = BTreeMap::new();
    for (dep_id, req, optional, order) in deps {
        dependencies.insert(
            ModId::parse(*dep_id).expect("valid dep id"),
            ModDependency {
                version_req: (*req).to_owned(),
                optional: *optional,
                order: *order,
            },
        );
    }
    let mut conflict_set = BTreeSet::new();
    for conflict_id in conflicts {
        conflict_set.insert(ModId::parse(*conflict_id).expect("valid conflict id"));
    }
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: format!("Mod {id}"),
        version,
        engine_compat: engine_compat.to_owned(),
        game_compat: None,
        dependencies,
        conflicts: conflict_set,
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

fn opts_engine_0_1_5() -> ModResolveOptions {
    ModResolveOptions::from_validation_options(&ModValidationOptions {
        engine_version: Some(ModSemVer::new(0, 1, 5)),
        game_id: Some(String::from("survivor")),
        game_version: Some(ModSemVer::new(1, 2, 0)),
    })
}

#[test]
fn multilevel_dependency_chain_and_soft_hard_tie_breaking() {
    // core <- weapons <- endgame
    // core <- biomes
    // ui has soft_before(endgame) and lower priority than biomes
    let core = ModResolveInput::from_manifest(build_manifest(
        "mod.core",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0, <0.2.0",
        &[],
        &[],
    ))
    .with_priority(0);

    let weapons = ModResolveInput::from_manifest(build_manifest(
        "mod.weapons",
        ModSemVer::new(1, 2, 0),
        ">=0.1.0, <0.2.0",
        &[("mod.core", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    ))
    .with_priority(10);

    let biomes = ModResolveInput::from_manifest(build_manifest(
        "mod.biomes",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0, <0.2.0",
        &[("mod.core", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    ))
    .with_priority(20);

    let endgame = ModResolveInput::from_manifest(build_manifest(
        "mod.endgame",
        ModSemVer::new(2, 0, 0),
        ">=0.1.0, <0.2.0",
        &[
            ("mod.weapons", ">=1.1.0", false, ModLoadOrder::LoadAfter),
            ("mod.missing_opt", "^1.0.0", true, ModLoadOrder::LoadAfter),
        ],
        &[],
    ))
    .with_priority(5);

    let ui = ModResolveInput::from_manifest(build_manifest(
        "mod.ui",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0, <0.2.0",
        &[],
        &[],
    ))
    .with_priority(15)
    .with_order_constraint(ModLoadOrderConstraint::soft_before(
        ModId::parse("mod.endgame").expect("id"),
    ))
    .with_order_constraint(ModLoadOrderConstraint::soft_after(
        ModId::parse("mod.nonexistent").expect("id"),
    ));

    let report = resolve_mod_plan(
        &[
            endgame.clone(),
            biomes.clone(),
            ui.clone(),
            weapons.clone(),
            core.clone(),
        ],
        &opts_engine_0_1_5(),
    );
    assert!(report.is_ok(), "diagnostics: {:?}", report.diagnostics);
    assert_eq!(report.schema_version, MOD_RESOLVE_PLAN_SCHEMA_VERSION);
    assert_eq!(report.error_count(), 0);
    assert_eq!(report.warning_count(), 0);

    let plan = report.plan.as_ref().expect("plan");
    assert_eq!(plan.len(), 5);
    assert_eq!(plan.applied_hard_edges, 3);
    assert_eq!(plan.applied_soft_edges, 1);
    assert_eq!(plan.dropped_soft_edges, 0);

    let order: Vec<&str> = plan.entries.iter().map(|e| e.id.as_str()).collect();
    // core (prio 0) unblocks weapons (10) and biomes (20); ui (15) is ready from start.
    // Ready order: core(0) -> weapons(10) -> ui(15) -> endgame(5, now unblocked!) -> biomes(20).
    assert_eq!(
        order,
        vec![
            "mod.core",
            "mod.weapons",
            "mod.ui",
            "mod.endgame",
            "mod.biomes"
        ]
    );
    assert!(
        plan.position_of(&ModId::parse("mod.core").expect("id"))
            < plan.position_of(&ModId::parse("mod.weapons").expect("id"))
    );
    assert!(
        plan.position_of(&ModId::parse("mod.ui").expect("id"))
            < plan.position_of(&ModId::parse("mod.endgame").expect("id"))
    );
}

#[test]
fn soft_cycle_is_dropped_while_hard_order_is_preserved() {
    let alpha = ModResolveInput::from_manifest(build_manifest(
        "mod.alpha",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[],
        &[],
    ))
    .with_order_constraint(ModLoadOrderConstraint {
        target: ModId::parse("mod.beta").expect("id"),
        order: ModLoadOrder::LoadBefore,
        strength: ModConstraintStrength::Hard,
    });

    let beta = ModResolveInput::from_manifest(build_manifest(
        "mod.beta",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[],
        &[],
    ))
    .with_order_constraint(ModLoadOrderConstraint::soft_before(
        ModId::parse("mod.alpha").expect("id"),
    ));

    let report = resolve_mod_plan(&[beta, alpha], &opts_engine_0_1_5());
    assert!(report.is_ok());
    assert_eq!(report.warning_count(), 1);
    assert_eq!(report.diagnostics[0].severity, ModResolveSeverity::Warning);
    assert_eq!(
        report.diagnostics[0].code,
        ModResolveDiagnosticCode::SoftOrderConstraintDropped
    );

    let plan = report.plan.as_ref().expect("plan");
    assert_eq!(plan.applied_hard_edges, 1);
    assert_eq!(plan.applied_soft_edges, 0);
    assert_eq!(plan.dropped_soft_edges, 1);
    let order: Vec<&str> = plan.entries.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(order, vec!["mod.alpha", "mod.beta"]);
}

#[test]
fn missing_dependency_version_mismatch_and_engine_incompatibility_diagnostics() {
    let mut base = build_manifest(
        "mod.base",
        ModSemVer::new(1, 0, 0),
        ">=0.2.0",
        &[],
        &[],
    );
    base.game_compat = Some(ModGameCompat {
        game_id: String::from("survivor"),
        version_req: String::from(">=2.0.0"),
    });

    let consumer = build_manifest(
        "mod.consumer",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0, <0.2.0",
        &[
            ("mod.base", ">=2.0.0", false, ModLoadOrder::LoadAfter),
            ("mod.ghost", "^1.0.0", false, ModLoadOrder::LoadAfter),
        ],
        &[],
    );

    let report = resolve_mod_manifests(&[consumer, base], &opts_engine_0_1_5());
    assert!(!report.is_ok());
    assert!(report.plan.is_none());

    let codes: BTreeSet<ModResolveDiagnosticCode> =
        report.diagnostics.iter().map(|d| d.code).collect();
    assert!(codes.contains(&ModResolveDiagnosticCode::EngineVersionIncompatible));
    assert!(codes.contains(&ModResolveDiagnosticCode::GameIncompatible));
    assert!(codes.contains(&ModResolveDiagnosticCode::DependencyVersionMismatch));
    assert!(codes.contains(&ModResolveDiagnosticCode::MissingDependency));
}

#[test]
fn mutual_conflict_bidirectional_from_manifest_and_input_overrides() {
    // Only mod.zeta declares conflict with mod.alpha via manifest.conflicts;
    // mod.alpha declares conflict with mod.omega via input.conflicts_with.
    let alpha = ModResolveInput::from_manifest(build_manifest(
        "mod.alpha",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[],
        &[],
    ))
    .with_conflict(ModId::parse("mod.omega").expect("id"));

    let zeta = ModResolveInput::from_manifest(build_manifest(
        "mod.zeta",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[],
        &["mod.alpha"],
    ));

    let omega = ModResolveInput::from_manifest(build_manifest(
        "mod.omega",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[],
        &[],
    ));

    let r1 = resolve_mod_plan(&[zeta.clone(), omega.clone(), alpha.clone()], &opts_engine_0_1_5());
    let r2 = resolve_mod_plan(&[alpha, zeta, omega], &opts_engine_0_1_5());
    assert!(!r1.is_ok());
    assert!(r1.plan.is_none());
    assert_eq!(r1.diagnostics.len(), 2);
    assert_eq!(r1.report_digest_blake3, r2.report_digest_blake3);
    assert_eq!(
        r1.to_deterministic_json(true),
        r2.to_deterministic_json(true)
    );
    assert!(
        r1.diagnostics
            .iter()
            .all(|d| d.code == ModResolveDiagnosticCode::MutualConflict)
    );
}

#[test]
fn cycle_detection_returns_canonical_closed_cycle_across_permutations() {
    let a = build_manifest(
        "mod.a",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[("mod.c", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );
    let b = build_manifest(
        "mod.b",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[("mod.a", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );
    let c = build_manifest(
        "mod.c",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[("mod.b", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );

    let r1 = resolve_mod_manifests(&[c.clone(), a.clone(), b.clone()], &opts_engine_0_1_5());
    let r2 = resolve_mod_manifests(&[b, c, a], &opts_engine_0_1_5());
    assert!(!r1.is_ok());
    assert!(r1.plan.is_none());
    assert_eq!(r1.cycles.len(), 1);
    let cycle: Vec<&str> = r1.cycles[0].iter().map(ModId::as_str).collect();
    assert_eq!(cycle, vec!["mod.a", "mod.b", "mod.c", "mod.a"]);
    assert_eq!(r1.report_digest_blake3, r2.report_digest_blake3);
    assert_eq!(
        r1.to_deterministic_json(false),
        r2.to_deterministic_json(false)
    );
}

#[test]
fn empty_set_and_buffer_reuse_bit_exact_determinism() {
    let empty_report = resolve_mod_plan(&[], &opts_engine_0_1_5());
    assert!(empty_report.is_ok());
    let empty_plan = empty_report.plan.as_ref().expect("empty plan");
    assert!(empty_plan.is_empty());
    assert_eq!(empty_plan.plan_digest_blake3, ModLoadPlan::empty().plan_digest_blake3);

    let m1 = ModResolveInput::from_manifest(build_manifest(
        "mod.one",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &[],
        &[],
    ))
    .with_priority(1);
    let m2 = ModResolveInput::from_manifest(build_manifest(
        "mod.two",
        ModSemVer::new(1, 1, 0),
        ">=0.1.0",
        &[("mod.one", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    ))
    .with_priority(2);
    let m3 = ModResolveInput::from_manifest(build_manifest(
        "mod.three",
        ModSemVer::new(1, 2, 0),
        ">=0.1.0",
        &[],
        &[],
    ))
    .with_priority(1);

    let r_a = resolve_mod_plan(&[m3.clone(), m2.clone(), m1.clone()], &opts_engine_0_1_5());
    let r_b = resolve_mod_plan(&[m1, m3, m2], &opts_engine_0_1_5());
    assert!(r_a.is_ok());
    assert_eq!(r_a, r_b);

    let plan_a = r_a.plan.as_ref().expect("plan a");
    let plan_b = r_b.plan.as_ref().expect("plan b");
    assert_eq!(plan_a.plan_digest_hex(), plan_b.plan_digest_hex());
    assert_eq!(r_a.report_digest_hex(), r_b.report_digest_hex());

    // Verify buffer reuse (`_into` APIs) clears stale contents and matches fresh allocations bit-for-bit.
    let mut json_buf = String::from("stale-buffer-garbage\r\n");
    r_a.to_deterministic_json_into(&mut json_buf, true);
    assert_eq!(json_buf, r_b.to_deterministic_json(true));
    assert!(json_buf.ends_with('\n'));
    assert!(!json_buf.contains("\r\n"));

    let mut plan_json_buf = String::from("dirty-plan-buffer");
    plan_a.to_deterministic_json_into(&mut plan_json_buf, false);
    assert_eq!(plan_json_buf, plan_b.to_deterministic_json(false));
    assert!(plan_json_buf.ends_with('\n'));
    assert!(!plan_json_buf.contains("\r\n"));

    let mut scratch = vec![0xAA_u8; 99];
    assert_eq!(
        plan_a.compute_digest_blake3_into(&mut scratch),
        plan_b.plan_digest_blake3
    );
    assert_eq!(
        r_a.compute_digest_blake3_into(&mut scratch),
        r_b.report_digest_blake3
    );
}
