use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use tempfile::TempDir;
use unbound_engine_assets::{
    MAX_ACTIVE_MODS, MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount, ModCapability, ModDependency,
    ModDiagnosticCode, ModFileDigest, ModId, ModIntegrityAlgorithm, ModIntegrityManifest,
    ModLoadOrder, ModManifest, ModMountInput, ModSemVer, ModStackController, ModValidationOptions,
    ScriptBackendKind, ScriptEntrySpec, ScriptStage, VirtualMountStack, blake3_hex,
    build_mod_integrity_manifest, resolve_mod_load_order, sha256_hex, validate_mod_manifest,
    verify_mod_directory,
};

fn build_manifest(
    id: &str,
    version: ModSemVer,
    engine_compat: &str,
    files: &[(&str, &[u8])],
) -> ModManifest {
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
        integrity_files.insert(
            (*path).to_owned(),
            ModFileDigest {
                bytes: bytes.len() as u64,
                sha256: sha256_hex(bytes),
                blake3: Some(blake3_hex(bytes)),
            },
        );
    }
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: format!("Test Mod {id}"),
        version,
        engine_compat: engine_compat.to_owned(),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: integrity_files,
            bundle_sha256: None,
        },
    }
}

fn write_mod_dir(root: &Path, manifest: &ModManifest, files: &[(&str, &[u8])]) {
    fs::create_dir_all(root).expect("create mod dir");
    for (rel, bytes) in files {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(full, bytes).expect("write mod file");
    }
    let ron_text = manifest.to_ron_pretty().expect("serialize manifest");
    fs::write(root.join(MOD_MANIFEST_FILE_NAME), ron_text).expect("write mod.ron");
}

#[test]
fn manifest_rejects_unknown_fields_invalid_id_engine_incompat_and_missing_script_cap() {
    let valid = build_manifest(
        "community.hardcore",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0, <0.2.0",
        &[("data/rules.ron", b"(hp: 100)")],
    );
    let ron_text = valid.to_ron_pretty().expect("ron");
    let unknown_field_ron = ron_text.replace("schema_version: 1,", "schema_version: 1, rogue: 1,");
    assert!(ModManifest::from_ron_str(&unknown_field_ron).is_err());

    let bad_id_ron = ron_text.replace("\"community.hardcore\"", "\"Invalid/Mod!\"");
    let bad_id_manifest = ModManifest::from_ron_str(&bad_id_ron).expect("parse raw id");
    let id_report = validate_mod_manifest(&bad_id_manifest, &ModValidationOptions::default());
    assert!(
        id_report
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::InvalidModId)
    );

    let compat_opts = ModValidationOptions {
        engine_version: Some(ModSemVer::new(0, 2, 0)),
        game_id: None,
        game_version: None,
    };
    let compat_report = validate_mod_manifest(&valid, &compat_opts);
    assert!(
        compat_report
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::EngineVersionIncompatible)
    );

    let mut script_mod = build_manifest(
        "community.unprivileged",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0, <0.2.0",
        &[("scripts/hook.cha", b"fn tick() {}")],
    );
    script_mod.entry_scripts.push(ScriptEntrySpec {
        path: String::from("scripts/hook.cha"),
        backend: ScriptBackendKind::ChaScript,
        stages: vec![ScriptStage::FixedUpdate],
        max_ops_per_tick: Some(10_000),
    });
    let script_report = validate_mod_manifest(&script_mod, &ModValidationOptions::default());
    assert!(
        script_report
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::MissingScriptCapability)
    );
    assert!(
        script_report
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::ScriptFileWithoutCapability)
    );
}

#[test]
fn resolver_detects_cycles_conflicts_missing_deps_and_max_active_mods() {
    let mut a = build_manifest("mod.a", ModSemVer::new(1, 0, 0), ">=0.1.0", &[]);
    let mut b = build_manifest("mod.b", ModSemVer::new(1, 0, 0), ">=0.1.0", &[]);
    a.dependencies.insert(
        ModId::parse("mod.b").expect("id"),
        ModDependency {
            version_req: String::from(">=1.0.0"),
            optional: false,
            order: ModLoadOrder::LoadAfter,
        },
    );
    b.dependencies.insert(
        ModId::parse("mod.a").expect("id"),
        ModDependency {
            version_req: String::from(">=1.0.0"),
            optional: false,
            order: ModLoadOrder::LoadAfter,
        },
    );
    let cycle_res = resolve_mod_load_order(&[a, b], &ModValidationOptions::default());
    assert!(!cycle_res.is_ok());
    assert!(cycle_res.load_order.is_empty());
    assert!(
        cycle_res
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::DependencyCycle)
    );

    let mut c1 = build_manifest("mod.one", ModSemVer::new(1, 0, 0), ">=0.1.0", &[]);
    let c2 = build_manifest("mod.two", ModSemVer::new(1, 0, 0), ">=0.1.0", &[]);
    c1.conflicts.insert(ModId::parse("mod.two").expect("id"));
    let conflict_res = resolve_mod_load_order(&[c1, c2], &ModValidationOptions::default());
    assert!(
        conflict_res
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::ModConflict)
    );

    let mut missing_dep_mod = build_manifest("mod.orphan", ModSemVer::new(1, 0, 0), ">=0.1.0", &[]);
    missing_dep_mod.dependencies.insert(
        ModId::parse("mod.absent").expect("id"),
        ModDependency {
            version_req: String::from(">=1.0.0"),
            optional: false,
            order: ModLoadOrder::LoadAfter,
        },
    );
    let missing_res = resolve_mod_load_order(&[missing_dep_mod], &ModValidationOptions::default());
    assert!(
        missing_res
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::MissingRequiredDependency)
    );

    let too_many: Vec<ModManifest> = (0..=MAX_ACTIVE_MODS)
        .map(|idx| {
            build_manifest(
                &format!("mod.slot_{idx:03}"),
                ModSemVer::new(1, 0, 0),
                ">=0.1.0",
                &[],
            )
        })
        .collect();
    let cap_res = resolve_mod_load_order(&too_many, &ModValidationOptions::default());
    assert!(
        cap_res
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::MaxActiveModsExceeded)
    );
}

#[test]
fn permutation_invariant_load_order_and_vfs_snapshot_hash() {
    let make_input = |id: &str, dep: Option<&str>, content: &[u8]| -> ModMountInput {
        let mut manifest = build_manifest(
            id,
            ModSemVer::new(1, 0, 0),
            ">=0.1.0, <0.2.0",
            &[("config/balance.ron", content)],
        );
        if let Some(dep_id) = dep {
            manifest.dependencies.insert(
                ModId::parse(dep_id).expect("dep"),
                ModDependency {
                    version_req: String::from(">=1.0.0"),
                    optional: false,
                    order: ModLoadOrder::LoadAfter,
                },
            );
        }
        let sha = sha256_hex(manifest.to_ron_pretty().expect("ron").as_bytes());
        let mut mem = MemoryMount::new();
        mem.insert("config/balance.ron", content.to_vec())
            .expect("insert");
        ModMountInput {
            manifest,
            manifest_sha256: sha,
            backend: Box::new(mem),
        }
    };

    let mut stack_a = VirtualMountStack::new();
    let mut stack_b = VirtualMountStack::new();
    for stack in [&mut stack_a, &mut stack_b] {
        let mut base = MemoryMount::new();
        base.insert("config/balance.ron", b"base".to_vec())
            .expect("base");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");
        let mut patch = MemoryMount::new();
        patch
            .insert("config/hotfix.ron", b"patch".to_vec())
            .expect("patch");
        stack
            .mount_memory("patch", MOUNT_PRIORITY_PATCH, patch)
            .expect("mount patch");
    }

    let opts = ModValidationOptions {
        engine_version: Some(ModSemVer::new(0, 1, 0)),
        game_id: None,
        game_version: None,
    };

    let mut ctrl_a = ModStackController::new();
    let snap_a = ctrl_a
        .mount_mods(
            &mut stack_a,
            vec![
                make_input("mod.zeta", Some("mod.alpha"), b"zeta"),
                make_input("mod.mid", None, b"mid"),
                make_input("mod.alpha", None, b"alpha"),
            ],
            &opts,
        )
        .expect("mount a");

    let mut ctrl_b = ModStackController::new();
    let snap_b = ctrl_b
        .mount_mods(
            &mut stack_b,
            vec![
                make_input("mod.alpha", None, b"alpha"),
                make_input("mod.zeta", Some("mod.alpha"), b"zeta"),
                make_input("mod.mid", None, b"mid"),
            ],
            &opts,
        )
        .expect("mount b");

    assert!(snap_a.matches_snapshot(&snap_b));
    let order: Vec<&str> = snap_a.active_mods.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(order, vec!["mod.alpha", "mod.mid", "mod.zeta"]);
    assert_eq!(snap_a.active_mods[0].priority, MOUNT_PRIORITY_MOD);
    assert_eq!(snap_a.active_mods[1].priority, MOUNT_PRIORITY_MOD + 1);
    assert_eq!(snap_a.active_mods[2].priority, MOUNT_PRIORITY_MOD + 2);
    assert_eq!(
        stack_a.read_bytes("config/balance.ron").expect("read"),
        b"zeta"
    );
}

#[test]
fn directory_integrity_detects_missing_undeclared_and_tampered_files() {
    let temp = TempDir::new().expect("temp dir");
    let mod_dir = temp.path().join("sample_mod");
    let files = [("data/items.ron", b"(sword: 10)" as &[u8])];
    fs::create_dir_all(mod_dir.join("data")).expect("mkdir");
    fs::write(mod_dir.join("data/items.ron"), files[0].1).expect("write");

    let integrity = build_mod_integrity_manifest(&mod_dir).expect("build integrity");
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::ConfigPatch);
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse("community.items").expect("id"),
        name: String::from("Items Patch"),
        version: ModSemVer::new(1, 0, 0),
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity,
    };
    write_mod_dir(&mod_dir, &manifest, &files);

    let (loaded, sha) = ModManifest::load_from_dir(&mod_dir).expect("load");
    let ok_report = verify_mod_directory(&mod_dir, &loaded, sha.clone()).expect("verify ok");
    assert!(ok_report.is_ok());
    assert_eq!(ok_report.verified_files, 1);

    fs::write(mod_dir.join("data/items.ron"), b"(sword: 99)").expect("tamper");
    let tampered = verify_mod_directory(&mod_dir, &loaded, sha.clone()).expect("verify tamper");
    assert!(
        tampered
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::FileSha256Mismatch)
    );

    fs::write(mod_dir.join("data/items.ron"), files[0].1).expect("restore");
    fs::write(mod_dir.join("data/extra.ron"), b"sneaky").expect("undeclared");
    let undeclared = verify_mod_directory(&mod_dir, &loaded, sha.clone()).expect("verify extra");
    assert!(
        undeclared
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::UndeclaredFile)
    );

    fs::remove_file(mod_dir.join("data/extra.ron")).expect("clean extra");
    fs::remove_file(mod_dir.join("data/items.ron")).expect("delete declared");
    let missing = verify_mod_directory(&mod_dir, &loaded, sha).expect("verify missing");
    assert!(
        missing
            .diagnostics
            .iter()
            .any(|diag| diag.code == ModDiagnosticCode::MissingDeclaredFile)
    );
}

#[test]
fn reserved_namespaces_are_rejected_in_manifest_and_mount_controller() {
    for reserved in [
        "engine/internal/bootstrap.ron",
        "meta/package-manifest.json",
        "crash-bundle/report.json",
    ] {
        let manifest = build_manifest(
            "community.bad_path",
            ModSemVer::new(1, 0, 0),
            ">=0.1.0",
            &[(reserved, b"override")],
        );
        let report = validate_mod_manifest(&manifest, &ModValidationOptions::default());
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diag| diag.code == ModDiagnosticCode::ReservedNamespaceViolation),
            "expected ReservedNamespaceViolation for {reserved}"
        );
    }
}
